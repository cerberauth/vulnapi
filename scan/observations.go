package scan

import (
	"context"
	"slices"

	"github.com/cerberauth/harnessx"
)

// withObservations makes check report each *finding.Finding it returns in
// Result.Data as an Observation of its finding, so the scan's per-finding
// results and coverage see it.
func withObservations(check harnessx.Check) harnessx.Check {
	if len(check.Findings) == 0 {
		return check
	}
	observe := func(r harnessx.Result) harnessx.Result {
		findings := resultFindings(r)
		if len(findings) == 0 {
			return r
		}
		r.Observations = slices.Clone(r.Observations)
		for _, f := range findings {
			r.Observations = append(r.Observations, harnessx.Observation{FindingID: f.FindingID, Title: check.Name, Evidence: f.Parameter, Confidence: harnessx.Confidence(f.Confidence), Exchange: f.Exchange, Baseline: f.BaselineExchange})
		}
		return r
	}
	if run := check.Run; run != nil {
		check.Run = func(ctx context.Context, t harnessx.Target, s harnessx.ResultStore) (harnessx.Result, error) {
			r, err := run(ctx, t, s)
			return observe(r), err
		}
	}
	if run := check.RunResource; run != nil {
		check.RunResource = func(ctx context.Context, t harnessx.Target, res harnessx.Resource, s harnessx.ResultStore) (harnessx.Result, error) {
			r, err := run(ctx, t, res, s)
			return observe(r), err
		}
	}
	if run := check.RunVariant; run != nil {
		check.RunVariant = func(ctx context.Context, t harnessx.Target, v string, s harnessx.ResultStore) (harnessx.Result, error) {
			r, err := run(ctx, t, v, s)
			return observe(r), err
		}
	}
	if run := check.RunResourceVariant; run != nil {
		check.RunResourceVariant = func(ctx context.Context, t harnessx.Target, res harnessx.Resource, v string, s harnessx.ResultStore) (harnessx.Result, error) {
			r, err := run(ctx, t, res, v, s)
			return observe(r), err
		}
	}
	return check
}
