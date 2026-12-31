package scan

import (
	"cmp"
	"context"
	"log/slog"
	"slices"
	"sync"

	"github.com/cerberauth/harnessx"
	"github.com/cerberauth/vulnapi/internal/operation"
)

// CheckOutcome is a check run on an operation which was skipped or failed.
type CheckOutcome struct {
	CheckID   string `json:"id"`
	Operation string `json:"operation,omitempty"`
	// Reason tells why the check was skipped, and Error why it failed.
	Reason string `json:"reason,omitempty"`
	Error  string `json:"error,omitempty"`
}

// logReporter implements harnessx.Reporter: it logs the outcome of each check
// and keeps the runs which did not happen.
type logReporter struct {
	ctx        context.Context //nolint:containedctx // the reporter hooks take none
	logger     *slog.Logger
	internal   map[harnessx.CheckID]bool
	operations map[string]string

	mu     sync.Mutex
	notRun []CheckOutcome
}

func newLogReporter(ctx context.Context, s *Scan) *logReporter {
	operations := make(map[string]string, len(s.Operations))
	for _, op := range s.Operations {
		id := cmp.Or(op.ID, operation.GenerateOperationID(op.Method, op.URL.Path))
		operations[id] = op.Method + " " + op.URL.Path
	}
	return &logReporter{ctx: ctx, logger: cmp.Or(s.Logger, slog.New(slog.DiscardHandler)), internal: s.internal, operations: operations}
}

func (r *logReporter) OnScanStart(harnessx.Target, int)                                 {}
func (r *logReporter) OnCheckStart(harnessx.Check, harnessx.Target, *harnessx.Resource) {}
func (r *logReporter) OnScanComplete(harnessx.ScanSummary)                              {}

func (r *logReporter) OnCheckComplete(result harnessx.Result) {
	// plumbing checks are only worth mentioning when they fail
	if r.internal[result.CheckID] && result.Err == nil {
		return
	}

	outcome := CheckOutcome{CheckID: string(result.CheckID), Operation: r.operations[result.ResourceID]}
	attrs := []any{"check", outcome.CheckID, "operation", outcome.Operation}
	status := "passed"
	switch {
	case result.Err != nil:
		status, outcome.Error = "errored", result.Err.Error()
		attrs = append(attrs, "error", outcome.Error)
	case result.Skipped:
		status, outcome.Reason = "skipped", result.SkipReason
		attrs = append(attrs, "reason", outcome.Reason)
	case vulnerable(result):
		status = "vulnerable"
	}
	r.logger.InfoContext(r.ctx, "check completed", append(attrs, "outcome", status, "duration", result.Duration)...)

	if result.Err != nil || result.Skipped {
		r.mu.Lock()
		r.notRun = append(r.notRun, outcome)
		r.mu.Unlock()
	}
}

func vulnerable(result harnessx.Result) bool {
	return len(resultFindings(result)) > 0 || reportedObservation(result) != nil
}

// outcomes returns the runs which did not happen, in a stable order: checks
// complete in any.
func (r *logReporter) outcomes() []CheckOutcome {
	r.mu.Lock()
	defer r.mu.Unlock()
	slices.SortFunc(r.notRun, func(a, b CheckOutcome) int {
		return cmp.Or(cmp.Compare(a.CheckID, b.CheckID), cmp.Compare(a.Operation, b.Operation))
	})
	return r.notRun
}
