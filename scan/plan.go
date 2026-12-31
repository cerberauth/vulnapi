package scan

import (
	"cmp"
	"context"
	"slices"
	"sync"

	"github.com/cerberauth/harnessx"
	"github.com/cerberauth/reportx/score"
	"github.com/cerberauth/vulnapi/internal/operation"
)

const jwtBaselineCheckID harnessx.CheckID = "jwt.baseline"

// preparationChecks only build data and send no request.
var preparationChecks = []harnessx.CheckID{OperationsLoaderCheckID, "jwt.probe_ctx", "proxy.cors.context"}

// Plan is what a scan would do.
type Plan struct {
	Target     string             `json:"target"`
	Operations []PlannedOperation `json:"operations"`
	Checks     []PlannedCheck     `json:"checks"`
	Skipped    []CheckOutcome     `json:"skipped"`
	// EstimatedRequests adds up the usual cost of the checks which would run.
	// Checks fuzzing or guessing values send more or fewer.
	EstimatedRequests int `json:"estimated_requests"`
}

// PlannedOperation is an operation the scan would probe.
type PlannedOperation struct {
	Method         string `json:"method"`
	URL            string `json:"url"`
	SecurityScheme string `json:"security_scheme"`
}

// PlannedCheck is a check which would run, on each of its operations.
type PlannedCheck struct {
	ID         string   `json:"id"`
	Severity   string   `json:"severity"`
	Operations []string `json:"operations"`
}

type planReporter struct {
	mu      sync.Mutex
	results []harnessx.Result
}

func (r *planReporter) OnScanStart(harnessx.Target, int)                                 {}
func (r *planReporter) OnCheckStart(harnessx.Check, harnessx.Target, *harnessx.Resource) {}
func (r *planReporter) OnScanComplete(harnessx.ScanSummary)                              {}
func (r *planReporter) OnCheckComplete(result harnessx.Result) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.results = append(r.results, result)
}

// withoutProbes returns check deciding whether it applies as usual, but doing
// nothing when it does.
func withoutProbes(check harnessx.Check) harnessx.Check {
	// the baseline reads the token, which other checks need to know about, and
	// sends nothing in a dry run
	if check.ID == jwtBaselineCheckID || slices.Contains(preparationChecks, check.ID) {
		return check
	}
	if check.RunResource != nil {
		check.RunResource = func(context.Context, harnessx.Target, harnessx.Resource, harnessx.ResultStore) (harnessx.Result, error) {
			return harnessx.Result{}, nil
		}
	}
	if check.Run != nil {
		check.Run = func(context.Context, harnessx.Target, harnessx.ResultStore) (harnessx.Result, error) {
			return harnessx.Result{}, nil
		}
	}
	return check
}

// Plan lists the operations of the scan, the checks which would run on them,
// the ones which would be skipped and why, without sending any request.
func (s *Scan) Plan(ctx context.Context) (*Plan, error) {
	if err := s.checkIncludeScansMatch(); err != nil {
		return nil, err
	}

	checks := s.filterChecks(append([]harnessx.Check{newOperationsLoaderCheck(s.Operations)}, s.harnessxChecks...))
	for i := range checks {
		checks[i] = withoutProbes(checks[i])
	}

	reporter := &planReporter{}
	target := s.target()
	if options, ok := target.Data.(*TargetOptions); ok {
		options.DryRun = true
	}
	if _, err := s.Engine.RunScenario(ctx, target, harnessx.Scenario{Checks: checks, Reporters: []harnessx.Reporter{reporter}}); err != nil {
		return nil, err
	}

	plan := &Plan{Target: target.URL, Operations: []PlannedOperation{}, Checks: []PlannedCheck{}, Skipped: []CheckOutcome{}}
	operations := map[string]string{}
	for _, op := range s.Operations {
		plan.Operations = append(plan.Operations, PlannedOperation{Method: op.Method, URL: op.URL.String(), SecurityScheme: op.PrimarySecurityScheme().GetName()})
		operations[cmp.Or(op.ID, operation.GenerateOperationID(op.Method, op.URL.Path))] = op.Method + " " + op.URL.Path
	}

	planned := map[harnessx.CheckID][]string{}
	definitions := map[harnessx.CheckID]harnessx.Check{}
	for _, check := range checks {
		definitions[check.ID] = check
	}
	for _, result := range reporter.results {
		check := definitions[result.CheckID]
		if s.internal[result.CheckID] {
			// plumbing fetching a response costs a request of its own
			if !result.Skipped && !slices.Contains(preparationChecks, result.CheckID) {
				plan.EstimatedRequests += max(check.Cost.Requests, 1)
			}
			continue
		}
		if result.Skipped {
			plan.Skipped = append(plan.Skipped, CheckOutcome{CheckID: string(result.CheckID), Operation: operations[result.ResourceID], Reason: result.SkipReason})
			continue
		}
		plan.EstimatedRequests += check.Cost.Requests
		name := operations[result.ResourceID]
		if name == "" {
			name = plan.Target
		}
		planned[result.CheckID] = append(planned[result.CheckID], name)
	}

	for id, names := range planned {
		slices.Sort(names)
		plan.Checks = append(plan.Checks, PlannedCheck{ID: string(id), Severity: string(score.Label(maxCVSSScore(definitions[id]))), Operations: names})
	}
	slices.SortFunc(plan.Checks, func(a, b PlannedCheck) int { return cmp.Compare(a.ID, b.ID) })
	slices.SortFunc(plan.Skipped, func(a, b CheckOutcome) int {
		return cmp.Or(cmp.Compare(a.CheckID, b.CheckID), cmp.Compare(a.Operation, b.Operation))
	})
	return plan, nil
}
