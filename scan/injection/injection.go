// Package injection runs the checks sending crafted input into the parameters
// of an operation. They are opt-in: nothing is sent unless intrusive checks
// are allowed, and unsafe methods also need to be.
package injection

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"slices"

	"github.com/cerberauth/harnessx"
	hxcheckdef "github.com/cerberauth/harnessx/checkdef"
	"github.com/cerberauth/reportx"
	"github.com/cerberauth/vulnapi/finding"
	"github.com/cerberauth/vulnapi/internal/checkutil"
	"github.com/cerberauth/vulnapi/openapi"
	"github.com/cerberauth/vulnapi/operation"
	"github.com/cerberauth/vulnapi/scan"
	"github.com/cerberauth/vulnapi/seclist"
)

// BaselineCheckID is the internal check sending each operation unmodified.
const BaselineCheckID harnessx.CheckID = "injection.baseline"

var errBudgetReached = errors.New("injection: request budget reached")

func skipReason(target harnessx.Target, resource harnessx.Resource) string {
	op, ok := checkutil.Operation(resource)
	if !ok {
		return "resource is missing operation data"
	}
	options := scan.GetTargetOptions(target)
	switch {
	case !options.AllowIntrusive:
		return "intrusive checks need --allow-intrusive"
	case !options.AllowUnsafeMethods && op.Method != http.MethodGet && op.Method != http.MethodHead && op.Method != http.MethodOptions:
		return "injecting into " + op.Method + " requests needs --allow-unsafe-methods"
	case len(openapi.InjectionPoints(op)) == 0:
		return "the operation has no injection point"
	}
	return ""
}

var skip = harnessx.SkipResourceWhen(func(_ context.Context, target harnessx.Target, resource harnessx.Resource, _ harnessx.ResultStore) string {
	return skipReason(target, resource)
})

// BaselineCheck captures the response the injected ones are compared to.
var BaselineCheck = harnessx.Check{
	ID:       BaselineCheckID,
	Name:     "Injection Baseline",
	Internal: true,
	Scope:    harnessx.ScopePerResource,
	Skip:     skip,
	RunResource: func(ctx context.Context, target harnessx.Target, resource harnessx.Resource, _ harnessx.ResultStore) (harnessx.Result, error) {
		op, ok := checkutil.Operation(resource)
		if !ok {
			return harnessx.Result{Err: errors.New("injection.baseline: resource missing *operation.Operation")}, nil
		}
		if budget := scan.GetTargetOptions(target).IntrusiveBudget; budget == nil || !budget.Take(resource.ID) {
			return harnessx.Result{Skipped: true, SkipReason: errBudgetReached.Error()}, nil
		}
		attempt, err := finding.FetchWithoutRedirect(ctx, op, op.PrimarySecurityScheme())
		if err != nil {
			return harnessx.Result{}, err
		}
		return harnessx.DataResult(attempt), nil
	},
}

// Registrations declares the check to the scans.
var Registrations = []scan.Registration{{Check: BaselineCheck, Targets: scan.KindAPI}}

// Session sends the injected requests of one check on one operation.
type Session struct {
	Operation *operation.Operation
	Baseline  *finding.Attempt

	budget     *scan.RequestBudget
	resourceID string
	confidence reportx.Confidence
}

// SetConfidence sets the confidence of what the probe reports, when it is not
// the one of the check.
func (s *Session) SetConfidence(c reportx.Confidence) {
	s.confidence = c
}

// Send sends the operation with value at point, without following redirects.
func (s *Session) Send(ctx context.Context, point openapi.InjectionPoint, value string) (*finding.Attempt, error) {
	injected, err := point.Inject(s.Operation, value)
	if err != nil {
		return nil, err
	}
	if !s.budget.Take(s.resourceID) {
		return nil, errBudgetReached
	}
	return finding.FetchWithoutRedirect(ctx, injected, injected.PrimarySecurityScheme())
}

// Confirm repeats the injected request of attempt, to rule out a transient
// response: it reports whether holds still does, lowering the confidence of the
// session when the request cannot be repeated.
func (s *Session) Confirm(ctx context.Context, attempt *finding.Attempt, holds func(again *finding.Attempt) bool) bool {
	if !s.budget.Take(s.resourceID) {
		s.confidence = reportx.ConfidenceFirm
		return true
	}
	// the check only runs on unsafe methods when the scan allows them
	confidence, confirmed := attempt.Confirm(ctx, "", true, holds)
	s.confidence = confidence
	return confirmed
}

// Probe sends the payloads of a technique at point, and returns the attempt
// proving the injection with its payload, or nil.
type Probe func(ctx context.Context, session *Session, point openapi.InjectionPoint) (*finding.Attempt, string, error)

// Technique is one class of injection.
type Technique struct {
	// Locations are the points the technique applies to.
	Locations []openapi.Location
	Probe     Probe
}

// Parameters are the locations holding a single value.
var Parameters = []openapi.Location{openapi.PathLocation, openapi.QueryLocation, openapi.HeaderLocation, openapi.CookieLocation, openapi.BodyLocation}

// NewCheck returns the check reporting the first injection point technique
// finds vulnerable on each operation.
func NewCheck(def hxcheckdef.CheckDef, technique Technique) harnessx.Check {
	check := hxcheckdef.NewResourceCheck(def, func(ctx context.Context, target harnessx.Target, resource harnessx.Resource, store harnessx.ResultStore) (harnessx.Result, error) {
		op, ok := checkutil.Operation(resource)
		if !ok {
			return harnessx.Result{Err: errors.New(def.ID + ": resource missing *operation.Operation")}, nil
		}
		baseline, ok := checkutil.Dependency[*finding.Attempt](store, BaselineCheckID, resource.ID)
		if !ok {
			return harnessx.Result{Skipped: true, SkipReason: "no baseline response"}, nil
		}
		session := &Session{Operation: op, Baseline: baseline, budget: scan.GetTargetOptions(target).IntrusiveBudget, resourceID: resource.ID}

		points := slices.DeleteFunc(openapi.InjectionPoints(op), func(p openapi.InjectionPoint) bool {
			return !slices.Contains(technique.Locations, p.In)
		})
		if len(points) == 0 {
			return harnessx.Result{Skipped: true, SkipReason: "no injection point for this check"}, nil
		}

		for i, point := range points {
			attempt, payload, err := technique.Probe(ctx, session, point)
			if errors.Is(err, errBudgetReached) {
				// reported as skipped so the coverage does not read as clean
				return harnessx.Result{Skipped: true, SkipReason: fmt.Sprintf("%s after %d of %d injection points", errBudgetReached, i, len(points))}, nil
			}
			if err != nil {
				return harnessx.Result{}, err
			}
			if attempt != nil {
				return harnessx.DataResult(&finding.Finding{
					Parameter:  string(point.In) + " " + point.Name,
					Attempt:    attempt,
					Baseline:   baseline,
					Confidence: session.confidence,
					Extra:      map[string]string{"location": string(point.In), "name": point.Name, "payload": payload},
				}), nil
			}
		}
		return harnessx.Result{}, nil
	}, hxcheckdef.WithSkip(skip))
	check.DependsOn = append(check.DependsOn, BaselineCheckID)
	return check
}

// Signatures are patterns of a response proving an injection.
type Signatures []*regexp.Regexp

// MustLoadSignatures reads the patterns of the embedded list name, one per
// line.
func MustLoadSignatures(name string) Signatures {
	list, err := seclist.NewSecListFromEmbeddedFile(name, name)
	if err != nil {
		panic(err)
	}
	signatures := make(Signatures, len(list.Items))
	for i, pattern := range list.Items {
		signatures[i] = regexp.MustCompile(pattern)
	}
	return signatures
}

// Match reports whether body holds one of the patterns.
func (s Signatures) Match(body []byte) bool {
	return slices.ContainsFunc(s, func(pattern *regexp.Regexp) bool { return pattern.Match(body) })
}

// SignatureProbe sends each payload appended to the value of the point, and
// reports the response holding a signature the baseline does not.
func SignatureProbe(signatures Signatures, payloads ...string) Probe {
	return func(ctx context.Context, session *Session, point openapi.InjectionPoint) (*finding.Attempt, string, error) {
		if signatures.Match(session.Baseline.Response.GetBody().Bytes()) {
			return nil, "", nil
		}
		for _, payload := range payloads {
			value := point.Value + payload
			attempt, err := session.Send(ctx, point, value)
			if err != nil {
				return nil, "", err
			}
			matches := func(a *finding.Attempt) bool { return signatures.Match(a.Response.GetBody().Bytes()) }
			if matches(attempt) && session.Confirm(ctx, attempt, matches) {
				return attempt, value, nil
			}
		}
		return nil, "", nil
	}
}
