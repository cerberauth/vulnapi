package scan

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/cerberauth/harnessx"
	"github.com/cerberauth/reportx"
	"github.com/cerberauth/reportx/enrich"
	"github.com/cerberauth/reportx/score"
	"github.com/cerberauth/vulnapi/auth"
	"github.com/cerberauth/vulnapi/finding"
	"github.com/cerberauth/vulnapi/operation"
)

const OperationsLoaderCheckID harnessx.CheckID = "_operations"

const defaultToolName = "vulnapi"

// informationalVector is the vector of an informational finding.
const informationalVector = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:N/SC:N/SI:N/SA:N"

func newOperationsLoaderCheck(ops operation.Operations) harnessx.Check {
	return harnessx.Check{
		ID:    OperationsLoaderCheckID,
		Name:  "Operations Loader",
		Scope: harnessx.ScopeGlobal,
		Run: func(_ context.Context, _ harnessx.Target, _ harnessx.ResultStore) (harnessx.Result, error) {
			resources := make([]harnessx.Resource, len(ops))
			for i, op := range ops {
				resources[i] = harnessx.Resource{
					// embedded checks look results up by resource ID, so
					// it cannot be empty
					ID:     cmp.Or(op.ID, operation.GenerateOperationID(op.Method, op.URL.Path)),
					URL:    op.URL.String(),
					Method: op.Method,
					Data:   op,
				}
			}
			return harnessx.Result{Resources: resources}, nil
		},
	}
}

// harnessxReporter bridges harnessx's live Reporter hooks to reportx: it
// accumulates reportx.Findings as checks complete and builds the final
// *reportx.Report once the scan finishes.
type harnessxReporter struct {
	title       string
	toolVersion string
	ctx         context.Context //nolint:containedctx // the reporter hooks take none
	checks      map[harnessx.CheckID]harnessx.Check
	internal    map[harnessx.CheckID]bool
	operations  operation.Operations
	skipped     int

	mu        sync.Mutex
	target    string
	resources map[string]*operation.Operation
	findings  []reportx.Finding
	report    *reportx.Report
	reportErr error

	// callbackMu serialises callback, as checks complete concurrently
	callbackMu sync.Mutex
	callback   func(*OperationScan)
}

func (a *harnessxReporter) OnScanStart(target harnessx.Target, _ int) {
	a.mu.Lock()
	a.target = target.URL
	a.resources = make(map[string]*operation.Operation)
	a.mu.Unlock()
}

func (a *harnessxReporter) OnCheckStart(_ harnessx.Check, _ harnessx.Target, _ *harnessx.Resource) {}

func (a *harnessxReporter) OnCheckComplete(result harnessx.Result) {
	if result.CheckID == OperationsLoaderCheckID {
		a.mu.Lock()
		for _, res := range result.Resources {
			if op, ok := harnessx.ResourceDataAs[*operation.Operation](res); ok {
				a.resources[res.ID] = op
			}
		}
		a.mu.Unlock()
	} else if a.internal[result.CheckID] {
		// what plumbing checks observe is only for the checks depending on them
		return
	} else if findings := resultFindings(result); len(findings) > 0 {
		check := a.check(result.CheckID)

		a.mu.Lock()
		for _, f := range findings {
			op := f.Operation
			if op == nil {
				op = a.resources[result.ResourceID]
			}
			a.findings = append(a.findings, toFinding(check, findingOf(check, f.FindingID), f, op, a.target))
		}
		a.mu.Unlock()
	} else if obs := reportedObservation(result); obs != nil {
		check := a.check(result.CheckID)
		f := &finding.Finding{Parameter: obs.Evidence, Exchange: obs.Exchange, BaselineExchange: obs.Baseline, Confidence: finding.ConfidenceOf(sameFinding(result.Observations, obs.FindingID), string(check.Confidence))}

		a.mu.Lock()
		a.findings = append(a.findings, toFinding(check, findingOf(check, obs.FindingID), f, a.resources[result.ResourceID], a.target))
		a.mu.Unlock()
	}

	a.progress(result)
}

// progress reports the finished run of a check which is counted.
func (a *harnessxReporter) progress(result harnessx.Result) {
	if a.callback == nil || a.internal[result.CheckID] {
		return
	}
	a.mu.Lock()
	op := a.resources[result.ResourceID]
	a.mu.Unlock()
	if op == nil && len(a.operations) > 0 {
		op = a.operations[0]
	}
	a.callbackMu.Lock()
	defer a.callbackMu.Unlock()
	a.callback(&OperationScan{Operation: op, CheckID: string(result.CheckID), CheckName: a.check(result.CheckID).Name})
}

func resultFindings(result harnessx.Result) []*finding.Finding {
	if f, ok := harnessx.DataAs[*finding.Finding](result); ok && f != nil {
		return []*finding.Finding{f}
	}
	findings, _ := harnessx.DataAs[[]*finding.Finding](result)
	return findings
}

func (a *harnessxReporter) OnScanComplete(summary harnessx.ScanSummary) {
	a.mu.Lock()
	findings := a.findings
	target := a.target
	scanErrors, coverage := a.scanStatus(summary.Results)
	a.mu.Unlock()

	if target == "" {
		target = "(offline)"
	}
	findings = append(findings, cleanFindings(summary.Coverage, target)...)

	report, err := reportx.NewBuilder().
		Title(a.title).
		Tool(defaultToolName, a.toolVersion).
		Target(target).
		Findings(findings).
		Errors(scanErrors).
		Coverage(coverage.Run, coverage.Skipped+a.skipped, coverage.Errored).
		Enrich(enrich.EnrichAll).
		Build(cmp.Or(a.ctx, context.Background()))

	a.mu.Lock()
	a.report = report
	a.reportErr = err
	a.mu.Unlock()
}

// scanStatus lists the checks that errored and counts run, skipped and
// errored checks, so a failed check does not read as "no issue" in the
// report. Internal checks are not counted, but their errors are listed.
// Callers must hold a.mu.
func (a *harnessxReporter) scanStatus(results []harnessx.Result) ([]reportx.ScanError, reportx.Coverage) {
	var scanErrors []reportx.ScanError
	var coverage reportx.Coverage
	for _, result := range results {
		internal := a.internal[result.CheckID]
		switch {
		case result.Err != nil:
			if !internal {
				coverage.Errored++
			}
			scanError := reportx.ScanError{
				CheckID: string(result.CheckID),
				Message: result.Err.Error(),
			}
			if op := a.resources[result.ResourceID]; op != nil {
				scanError.Resource = op.URL.String()
			}
			scanErrors = append(scanErrors, scanError)
		case internal:
		case result.Skipped:
			coverage.Skipped++
		default:
			coverage.Run++
		}
	}

	// Results arrive in completion order; sort for a stable report.
	slices.SortFunc(scanErrors, func(x, y reportx.ScanError) int {
		return cmp.Or(cmp.Compare(x.CheckID, y.CheckID), cmp.Compare(x.Resource, y.Resource))
	})

	return scanErrors, coverage
}

// Report returns the reportx.Report built from the scan. Safe to call once
// the harnessx engine.Run that registered this reporter has returned, since
// OnScanComplete runs synchronously beforehand.
func (a *harnessxReporter) Report() (*reportx.Report, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.reportErr != nil {
		return nil, fmt.Errorf("building report: %w", a.reportErr)
	}
	if a.report == nil {
		return nil, errors.New("building report: scan did not complete")
	}
	return a.report, nil
}

func (a *harnessxReporter) check(id harnessx.CheckID) harnessx.Check {
	if c, ok := a.checks[id]; ok {
		return c
	}
	return harnessx.Check{ID: id}
}

// findingOf returns the definition of id among the findings check declares,
// or its only finding when id is empty.
func findingOf(check harnessx.Check, id harnessx.FindingID) harnessx.Finding {
	for _, f := range check.Findings {
		if f.ID == id || (id == "" && len(check.Findings) == 1) {
			return f
		}
	}
	return harnessx.Finding{ID: id}
}

// reportedObservation returns the first observation of result that is not
// informational, or nil.
func reportedObservation(result harnessx.Result) *harnessx.Observation {
	for i, o := range result.Observations {
		if !o.Informational {
			return &result.Observations[i]
		}
	}
	return nil
}

// sameFinding returns the observations of the finding id which are not
// informational: they are reported as one.
func sameFinding(observations []harnessx.Observation, id harnessx.FindingID) []harnessx.Observation {
	return slices.DeleteFunc(slices.Clone(observations), func(o harnessx.Observation) bool {
		return o.Informational || o.FindingID != id
	})
}

func toFinding(check harnessx.Check, hf harnessx.Finding, f *finding.Finding, op *operation.Operation, target string) reportx.Finding {
	now := time.Now()

	confidence := f.Confidence
	if f.Informational {
		hf.CVSSScore, hf.CVSSVector = 0, informationalVector
	} else {
		confidence = cmp.Or(confidence, reportx.Confidence(check.Confidence))
	}

	rf := reportx.Finding{
		ID:           string(check.ID),
		Title:        check.Name,
		Severity:     score.Label(hf.CVSSScore),
		CVSS40Score:  hf.CVSSScore,
		CVSS40Vector: hf.CVSSVector,
		CWEID:        hf.CWEID,
		OwaspTop10:   hf.OWASP,
		CAPECID:      hf.CAPECID,
		Parameter:    f.Parameter,
		Description:  check.Description,
		Status:       reportx.StatusActive,
		Confidence:   confidence,
		FirstSeen:    now,
		LastSeen:     now,
		Tags:         hf.Tags,
	}
	if hf.Link != "" {
		rf.References = []string{hf.Link}
	}

	extra := map[string]string{}
	if hf.ID != "" {
		extra["finding_id"] = string(hf.ID)
	}
	var redactHeaders, secrets []string
	if op != nil {
		redactHeaders = apiKeyHeaderNames(op)
		for _, ss := range op.SecuritySchemes() {
			secrets = append(secrets, ss.Secrets()...)
		}
		rf.URL = op.URL.String()
		extra["operation_id"] = op.GetID()
		extra["operation_method"] = op.Method
		if ss := op.PrimarySecurityScheme(); ss != nil {
			extra["security_scheme_type"] = string(ss.GetType())
			extra["security_scheme_scheme"] = string(ss.GetScheme())
			extra["security_scheme_name"] = ss.GetName()
		}
	} else if target != "" {
		rf.URL = target
	}
	if ev := finding.Evidence(f, secrets, redactHeaders...); ev != nil {
		rf.Evidence = ev
		if f.Attempt != nil {
			extra["attempt_id"] = f.Attempt.ID
		}
	}
	for k, v := range f.Extra {
		extra[k] = v
	}
	if len(extra) > 0 {
		rf.Extra = extra
	}

	return rf
}

// apiKeyHeaderNames returns the header names op sends API keys in, so they
// are redacted from evidence along with the standard credential headers.
func apiKeyHeaderNames(op *operation.Operation) []string {
	var names []string
	for _, ss := range op.SecuritySchemes() {
		if ss.GetType() == auth.ApiKey && ss.GetIn() != nil && *ss.GetIn() == auth.InHeader {
			names = append(names, ss.GetName())
		}
	}
	return names
}

// cleanFindings lists, as mitigated findings, the finding types the scan
// tested without observing them, so the report shows what was tested and
// found nothing.
func cleanFindings(coverage []harnessx.FindingCoverage, target string) []reportx.Finding {
	var out []reportx.Finding
	for _, c := range coverage {
		if c.Status != harnessx.FindingClean {
			continue
		}
		f := c.Finding
		rf := reportx.Finding{
			ID:           string(f.ID),
			Title:        cmp.Or(f.Name, string(f.ID)),
			Description:  f.Description,
			URL:          target,
			CVSS40Score:  f.CVSSScore,
			CVSS40Vector: f.CVSSVector,
			CWEID:        f.CWEID,
			OwaspTop10:   f.OWASP,
			CAPECID:      f.CAPECID,
			Tags:         f.Tags,
			Status:       reportx.StatusMitigated,
			Extra:        map[string]string{"finding_id": string(f.ID)},
		}
		if f.CVSSScore > 0 {
			rf.Severity = score.Label(f.CVSSScore)
		}
		if f.Link != "" {
			rf.References = []string{f.Link}
		}
		checks := make([]string, len(c.Checks))
		for i, id := range c.Checks {
			checks[i] = string(id)
		}
		rf.Extra["checks"] = strings.Join(checks, ",")
		out = append(out, rf)
	}
	return out
}
