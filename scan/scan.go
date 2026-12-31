package scan

import (
	"cmp"
	"context"
	"fmt"
	"log/slog"
	"maps"
	"path"
	"slices"
	"strings"
	"time"

	"github.com/cerberauth/harnessx"
	"github.com/cerberauth/harnessx/callback"
	"github.com/cerberauth/harnessx/reporters"
	"github.com/cerberauth/reportx"
	"github.com/cerberauth/vulnapi/internal/operation"
	"github.com/cerberauth/x/telemetryx"
	"github.com/cerberauth/x/telemetryx/scanmetrics"
	"github.com/getargvio/argvio-go"
	"go.opentelemetry.io/otel"
)

type ScanOptions struct {
	IncludeScans []string
	ExcludeScans []string

	// MinSeverity, when set, restricts the scan to checks with a finding
	// whose CVSS score is >= *MinSeverity — checks that can never reach the
	// severity threshold don't run at all. A dependency of a kept check
	// still runs regardless of its own score.
	MinSeverity *float64

	// ShortCircuit skips checks whose findings are already covered (see
	// harnessx.WithShortCircuit). Budget caps the requests of the scan (see
	// harnessx.WithBudget); 0 means no budget.
	ShortCircuit harnessx.ShortCircuitMode
	Budget       int

	// AllowUnsafeMethods lets checks send unsafe HTTP methods (POST, PUT,
	// PATCH, DELETE) the operation does not declare, with valid credentials.
	AllowUnsafeMethods bool

	// Callback confirms the requests the target sends out of band, and
	// CallbackWait is how long to wait for one. Checks needing them are
	// skipped when Callback is nil.
	Callback     callback.Collector
	CallbackWait time.Duration
	// PrimaryIdentity names the identity the operations are sent with, and
	// Identities are the other ones checks replay them with. ObjectIDs are
	// identifiers, by parameter name, of objects the primary identity owns.
	PrimaryIdentity Identity
	Identities      []Identity
	ObjectIDs       map[string]string
	// AllowIntrusive runs the checks sending crafted input into parameters,
	// within IntrusiveBudget requests for the scan and IntrusiveOperationBudget
	// per operation (0 = default).
	AllowIntrusive           bool
	IntrusiveBudget          int
	IntrusiveOperationBudget int

	// Operations restricts the scan to the operations it matches.
	Operations *OperationFilter

	// SkipUnknownScans ignores IncludeScans patterns matching no check
	// (e.g. checks of another build) instead of failing the scan; they are
	// listed in Scan.UnknownScans.
	SkipUnknownScans bool

	// JWT holds the inputs the JWT checks need beyond the token.
	JWT JWTOptions

	// Logger receives the outcome of each check, discarded when nil.
	Logger *slog.Logger

	// DryRun builds a scan to plan it: nothing is sent, not even to check
	// that the target is reachable.
	DryRun bool

	// RequiredOperationMatches holds the parts of Operations which must each
	// match an operation, so that a mistyped one fails the scan.
	RequiredOperationMatches *OperationFilter

	// SkippedOperations counts the operations of the target left out of the
	// scan, reported as skipped in its coverage.
	SkippedOperations int

	// Title names the report (e.g. "cURL Scan", "OpenAPI Scan"). Defaults to
	// "Scan" when empty.
	Title string
	// ToolVersion is recorded in the report metadata.
	ToolVersion string
}

type Scan struct {
	*ScanOptions

	Engine *harnessx.Engine

	Operations operation.Operations

	UnknownScans []string
	// NotRun lists the checks the last Execute skipped or failed to run.
	NotRun []CheckOutcome

	harnessxChecks []harnessx.Check
	checks         map[harnessx.CheckID]harnessx.Check
	// internal holds the plumbing checks: they only run for the checks
	// depending on them and are not counted.
	internal map[harnessx.CheckID]bool
}

const otelName = "github.com/cerberauth/vulnapi/scan"

func NewScan(engine *harnessx.Engine, operations operation.Operations, opts *ScanOptions) (*Scan, error) {
	if engine == nil {
		return nil, fmt.Errorf("a scan must have an engine")
	}
	if len(operations) == 0 {
		return nil, fmt.Errorf("a scan must have at least one operation")
	}

	if opts == nil {
		opts = &ScanOptions{}
	}
	if opts.Title == "" {
		opts.Title = "Scan"
	}
	// empty patterns select nothing and are dropped
	isEmpty := func(pattern string) bool { return pattern == "" }
	opts.IncludeScans = slices.DeleteFunc(slices.Clone(opts.IncludeScans), isEmpty)
	opts.ExcludeScans = slices.DeleteFunc(slices.Clone(opts.ExcludeScans), isEmpty)
	for _, pattern := range append(slices.Clone(opts.IncludeScans), opts.ExcludeScans...) {
		if err := validateScanPattern(pattern); err != nil {
			return nil, err
		}
	}

	if unmatched := opts.RequiredOperationMatches.Unmatched(operations); len(unmatched) > 0 {
		return nil, fmt.Errorf("no operation matches %s", strings.Join(unmatched, ", "))
	}
	if description := opts.Operations.String(); description != "" {
		opts.Title += " (filtered: " + description + ")"
	}

	if opts.Operations != nil {
		operations = opts.Operations.Filter(operations)
		if len(operations) == 0 {
			return nil, fmt.Errorf("no operation matches the operation filters")
		}
	}

	return &Scan{
		ScanOptions: opts,

		Engine: engine,

		Operations:     operations,
		harnessxChecks: []harnessx.Check{},
		checks:         map[harnessx.CheckID]harnessx.Check{},
		internal:       map[harnessx.CheckID]bool{OperationsLoaderCheckID: true},
	}, nil
}

// targetIdentities lists the identities of the scan for the engine, which
// skips the checks requiring more of them than configured.
func (s *Scan) targetIdentities() []harnessx.Identity {
	identities := []harnessx.Identity{{Name: cmp.Or(s.PrimaryIdentity.Name, "primary")}}
	for _, identity := range s.Identities {
		identities = append(identities, harnessx.Identity{Name: identity.Name})
	}
	return identities
}

// JWTOptions holds what the JWT checks are told about the token under test.
type JWTOptions struct {
	// HMACSecret is the known secret, used to re-sign mutated tokens even
	// when jwt.weak_secret cannot crack it.
	HMACSecret         string
	OtherAudienceToken string
	OtherIssuerToken   string
	MaxTokenLifetime   time.Duration
	// PublicKeyPEM overrides the public key looked up in the JWKS.
	PublicKeyPEM []byte
	// NoKeyDiscovery does not fetch the public key from the JWKS of the target.
	NoKeyDiscovery bool
}

// TargetOptions holds the scan options checks need, passed to them as the
// harnessx.Target data.
type TargetOptions struct {
	AllowUnsafeMethods bool
	JWT                JWTOptions
	CrackCache         *CrackCache
	// DryRun tells the checks preparing data not to fetch any.
	DryRun          bool
	Callback        callback.Collector
	CallbackWait    time.Duration
	PrimaryIdentity Identity
	Identities      []Identity
	ObjectIDs       map[string]string
	AllowIntrusive  bool
	IntrusiveBudget *RequestBudget
}

// GetTargetOptions returns the TargetOptions of a target built by Execute,
// or the zero (safest) options for any other target.
func GetTargetOptions(target harnessx.Target) TargetOptions {
	if options, ok := target.Data.(*TargetOptions); ok && options != nil {
		return *options
	}
	return TargetOptions{}
}

// GetOperationsScans lists the runs the scan reports: each check kept by the
// filters, internal ones excluded, on each operation it applies to.
func (s *Scan) GetOperationsScans() []OperationScan {
	operationsScans := []OperationScan{}
	for _, check := range s.filterChecks(s.harnessxChecks) {
		if s.internal[check.ID] {
			continue
		}
		operations := s.Operations
		if check.RunResource == nil {
			operations = operations[:1]
		}
		for _, op := range operations {
			operationsScans = append(operationsScans, OperationScan{
				Operation: op,
				CheckID:   string(check.ID),
				CheckName: check.Name,
			})
		}
	}
	return operationsScans
}

// AddCheck registers check with the scan. A check reports the findings it
// declares; one marked Internal only fetches data for others, so it is neither
// selectable with --scans nor counted.
//
// check is always registered with the harnessx engine, even when it doesn't
// match --scans/--exclude-scans: Execute filters the checks to run, keeping the
// dependencies of the ones it keeps.
func (s *Scan) AddCheck(check harnessx.Check) *Scan {
	if check.Internal {
		s.internal[check.ID] = true
		// harnessx hides internal checks from reporters, which would also hide
		// their errors: the scan keeps track of those which only fetch data
		check.Internal = len(check.Findings) > 0
	}
	check = withObservations(check)
	if len(check.Findings) > 0 && !s.internal[check.ID] {
		s.checks[check.ID] = check
	}
	check.DependsOn = append([]harnessx.CheckID{OperationsLoaderCheckID}, check.DependsOn...)
	s.harnessxChecks = append(s.harnessxChecks, check)
	return s
}

// Checks returns the checks that report findings, keyed by ID.
func (s *Scan) Checks() map[harnessx.CheckID]harnessx.Check {
	return maps.Clone(s.checks)
}

func (s *Scan) Execute(ctx context.Context, scanCallback func(operationScan *OperationScan)) (*reportx.Report, []error, error) {
	if scanCallback == nil {
		scanCallback = func(operationScan *OperationScan) {}
	}

	adapter := &harnessxReporter{
		title:       s.Title,
		toolVersion: s.ToolVersion,
		ctx:         ctx,
		checks:      s.checks,
		internal:    s.internal,
		operations:  s.Operations,
		skipped:     s.SkippedOperations,
		callback:    scanCallback,
	}

	if err := s.checkIncludeScansMatch(); err != nil {
		return nil, nil, err
	}

	loaderCheck := newOperationsLoaderCheck(s.Operations)
	checks := s.filterChecks(append([]harnessx.Check{loaderCheck}, s.harnessxChecks...))
	operationsPerScan.Record(ctx, float64(len(s.Operations)))
	s.recordCheckRuns(ctx, checks)

	// OpenTelemetry keeps the scan and check spans and timings for
	// observability; the product metrics go to Argvio.
	otelReporter, _ := reporters.NewOTelReporter(
		ctx,
		otel.Tracer(otelName),
		telemetryx.GetMeterProvider().Meter(otelName),
		reporters.WithPrefix("vulnapi.scan"),
	)
	metricsReporter := scanmetrics.New(ctx, scanmetrics.Config{
		Checks:        slices.Collect(maps.Values(s.checks)),
		CountFindings: countFindings,
	})

	target := s.target()
	logReporter := newLogReporter(ctx, s)
	scenario := harnessx.Scenario{
		Checks:    checks,
		Reporters: []harnessx.Reporter{otelReporter, adapter, metricsReporter, newCheckMetricsReporter(ctx, s.internal), logReporter},
	}
	summary, err := s.Engine.RunScenario(ctx, target, scenario,
		harnessx.WithShortCircuit(cmp.Or(s.ShortCircuit, harnessx.ShortCircuitOff)),
		harnessx.WithBudget(s.Budget),
	)
	if err != nil {
		return nil, nil, err
	}

	var errs []error
	for _, result := range summary.Results {
		if result.Err != nil {
			errs = append(errs, result.Err)
		}
	}

	s.NotRun = logReporter.outcomes()

	report, err := adapter.Report()
	if err != nil {
		return nil, errs, err
	}
	return report, errs, nil
}

// operationsPerScan is how many API operations each scan covers
// (Argvio catalog).
var operationsPerScan = argvio.NewValue("scan.operations", argvio.WithUnit(argvio.UnitCount))

// checkRuns counts, per check that runs after --include-scans/--exclude-scans
// filtering, the operations it runs on (Argvio catalog). It tells which
// checks users keep and which they filter out; the filter values themselves
// are user input and are never sent.
var checkRuns = argvio.NewCounter("scan.check-operations", argvio.Dims("check"))

func (s *Scan) recordCheckRuns(ctx context.Context, checks []harnessx.Check) {
	for _, check := range checks {
		if s.internal[check.ID] {
			continue
		}
		count := int64(1)
		if check.Scope == harnessx.ScopePerResource {
			count = int64(len(s.Operations))
		}
		if count > 0 {
			checkRuns.Add(ctx, count, scanmetrics.Identifier(string(check.ID)))
		}
	}
}

// countFindings counts a vulnapi check's finding for scanmetrics: checks
// report one *finding.Finding, or embedded checks observations, per
// vulnerable operation.
func countFindings(result harnessx.Result) (int, bool) {
	findings := resultFindings(result)
	if len(findings) > 0 {
		return len(findings), true
	}
	if reportedObservation(result) != nil {
		return 1, true
	}
	return 0, false
}

// legacyCheckIDAliases maps a check's current ID to IDs it was previously
// known under, so renamed/split checks keep matching users' existing
// --include-scans/--exclude-scans values. Populated at init time by the
// check packages that renamed their IDs (see RegisterLegacyCheckIDAlias).
var legacyCheckIDAliases = map[string][]string{}

// RegisterLegacyCheckIDAlias records that newID was previously known as one
// or more oldIDs, so shouldAddScan keeps matching the old IDs after a check
// is renamed or split. Intended to be called from a check package's init().
func RegisterLegacyCheckIDAlias(newID string, oldIDs ...string) {
	legacyCheckIDAliases[newID] = append(legacyCheckIDAliases[newID], oldIDs...)
}

func LegacyCheckIDAliases(id string) []string {
	return slices.Clone(legacyCheckIDAliases[id])
}

func (s *Scan) shouldAddScan(scanID string) bool {
	if len(s.ExcludeScans) > 0 && s.matchesExcludeScans(scanID) {
		return false
	}
	if len(s.IncludeScans) > 0 {
		return s.matchesIncludeScans(scanID)
	}
	return true
}

func (s *Scan) matchesExcludeScans(scanID string) bool {
	ids := append([]string{scanID}, legacyCheckIDAliases[scanID]...)
	for _, id := range ids {
		if contains(s.ExcludeScans, id) {
			return true
		}
	}
	return false
}

func (s *Scan) matchesIncludeScans(scanID string) bool {
	ids := append([]string{scanID}, legacyCheckIDAliases[scanID]...)
	for _, id := range ids {
		if contains(s.IncludeScans, id) {
			return true
		}
	}
	return false
}

// filterChecks translates --scans/--exclude-scans/MinSeverity into the
// checks passed to Engine.RunScenario. Unlike harnessx.Engine.Run,
// RunScenario runs scenario.Checks as-is with no built-in filtering, so
// Scan applies --scans/--exclude-scans (via shouldAddScan) and MinSeverity
// (on the CVSS scores of the findings each check carries) itself, keeping
// internal (data-provider) checks unconditionally and pulling in the
// transitive DependsOn closure of whatever's kept — otherwise a kept check
// could depend on one that got filtered out and fail with
// harnessx.ErrUnknownDependency, and a run whose filters match nothing would
// drop even the loader and error with harnessx.ErrNoChecks, which internal
// checks are never meant to be subject to.
func (s *Scan) filterChecks(checks []harnessx.Check) []harnessx.Check {
	hasScanFilter := len(s.IncludeScans) > 0 || len(s.ExcludeScans) > 0
	hasSeverityFilter := s.MinSeverity != nil
	if !hasScanFilter && !hasSeverityFilter {
		return checks
	}

	byID := make(map[harnessx.CheckID]harnessx.Check, len(checks))
	for _, c := range checks {
		byID[c.ID] = c
	}

	keep := func(c harnessx.Check) bool {
		if c.ID == OperationsLoaderCheckID {
			return true
		}
		// plumbing checks only run as dependencies of a kept check
		if s.internal[c.ID] {
			return false
		}
		if hasScanFilter && !s.shouldAddScan(string(c.ID)) {
			return false
		}
		if hasSeverityFilter && maxCVSSScore(c) < *s.MinSeverity {
			return false
		}
		return true
	}

	selected := make(map[harnessx.CheckID]struct{}, len(checks))
	for _, c := range checks {
		if keep(c) {
			selected[c.ID] = struct{}{}
		}
	}

	queue := make([]harnessx.CheckID, 0, len(selected))
	for id := range selected {
		queue = append(queue, id)
	}
	for len(queue) > 0 {
		id := queue[len(queue)-1]
		queue = queue[:len(queue)-1]
		c, ok := byID[id]
		if !ok {
			continue
		}
		for _, dep := range c.DependsOn {
			if _, has := selected[dep]; has {
				continue
			}
			selected[dep] = struct{}{}
			queue = append(queue, dep)
		}
	}

	filtered := make([]harnessx.Check, 0, len(selected))
	for _, c := range checks {
		if _, ok := selected[c.ID]; ok {
			filtered = append(filtered, c)
		}
	}
	return filtered
}

// validateScanPattern returns an error for a malformed --scans or
// --exclude-scans glob pattern.
func validateScanPattern(pattern string) error {
	if _, err := path.Match(pattern, ""); err != nil {
		return fmt.Errorf("invalid scan pattern %q: %w", pattern, err)
	}
	return nil
}

// matchScanPattern reports whether a --scans or --exclude-scans pattern
// selects the check id. A pattern matches the exact id, a glob over the
// whole id (e.g. "jwt.*"), or a family of ids it is a prefix of, up to a
// "." or "_" boundary (e.g. "misconfiguration.http_headers" or "jwt").
// Patterns are anchored: "http" does not match "misconfiguration.http_trace".
func matchScanPattern(pattern string, id string) bool {
	if pattern == id {
		return true
	}
	if ok, _ := path.Match(pattern, id); ok {
		return true
	}
	return strings.HasPrefix(id, pattern+".") || strings.HasPrefix(id, pattern+"_")
}

// MatchesScanID reports whether pattern selects the check id, or one of
// the legacy IDs it was known under.
func MatchesScanID(pattern string, id string) bool {
	ids := append([]string{id}, legacyCheckIDAliases[id]...)
	return slices.ContainsFunc(ids, func(id string) bool { return matchScanPattern(pattern, id) })
}

func contains(patterns []string, id string) bool {
	for _, pattern := range patterns {
		if matchScanPattern(pattern, id) {
			return true
		}
	}
	return false
}

// checkIncludeScansMatch returns an error naming the --scans patterns that
// match none of the registered checks, which is most likely a typo.
func (s *Scan) checkIncludeScansMatch() error {
	var unknown []string
	for _, pattern := range s.IncludeScans {
		matched := false
		for _, check := range s.harnessxChecks {
			ids := append([]string{string(check.ID)}, legacyCheckIDAliases[string(check.ID)]...)
			if slices.ContainsFunc(ids, func(id string) bool { return matchScanPattern(pattern, id) }) {
				matched = true
				break
			}
		}
		if !matched {
			unknown = append(unknown, pattern)
		}
	}
	if len(unknown) > 0 && s.SkipUnknownScans {
		s.UnknownScans = unknown
		return nil
	}
	if len(unknown) > 0 {
		return fmt.Errorf("no scan matches %s", strings.Join(unknown, ", "))
	}
	return nil
}

func maxCVSSScore(c harnessx.Check) float64 {
	highest := 0.0
	for _, f := range c.Findings {
		highest = max(highest, f.CVSSScore)
	}
	return highest
}

// target returns the harnessx target of the scan.
func (s *Scan) target() harnessx.Target {
	return harnessx.Target{
		URL: reportTarget(s.Operations),
		Data: &TargetOptions{
			AllowUnsafeMethods: s.AllowUnsafeMethods,
			JWT:                s.JWT,
			CrackCache:         NewCrackCache(),
			Callback:           s.Callback,
			CallbackWait:       s.CallbackWait,
			PrimaryIdentity:    s.PrimaryIdentity,
			Identities:         s.Identities,
			ObjectIDs:          s.ObjectIDs,
			AllowIntrusive:     s.AllowIntrusive,
			IntrusiveBudget:    NewRequestBudget(s.IntrusiveBudget, s.IntrusiveOperationBudget),
		},
		Identities: s.targetIdentities(),
	}
}
