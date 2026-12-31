package cmd

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"text/tabwriter"

	"github.com/cerberauth/harnessx/callback"
	"github.com/cerberauth/vulnapi/scan"
	"github.com/cerberauth/x/telemetryx"
	"github.com/spf13/cobra"
)

var errDryRun = errors.New("dry run: no request is sent")

type dryRunTransport struct{}

func (dryRunTransport) RoundTrip(*http.Request) (*http.Response, error) { return nil, errDryRun }

// plannedCallback stands for the callback endpoint in a plan.
type plannedCallback struct{}

func (plannedCallback) NewToken(string, string) (string, string) { return "", "" }
func (plannedCallback) Received(context.Context, string) (callback.Hit, bool) {
	return callback.Hit{}, false
}
func (plannedCallback) Handle(string, http.Handler) error { return errDryRun }
func (plannedCallback) Close() error                      { return nil }

func hasCallbackFlags(cmd *cobra.Command) bool {
	listen, _ := cmd.Flags().GetString("callback-listen")
	url, _ := cmd.Flags().GetString("callback-url")
	return listen != "" || url != ""
}

// writePlans prints what the scans would do, as tables, or as a JSON document
// with --format json.
func writePlans(ctx context.Context, cmd *cobra.Command, scans []*scan.Scan) error {
	plans := make([]*scan.Plan, len(scans))
	for i, s := range scans {
		ApplyIntrusiveFlags(cmd, s.ScanOptions)
		if hasCallbackFlags(cmd) {
			// planned as configured, without listening nor polling
			s.Callback = plannedCallback{}
		}
		plan, err := s.Plan(ctx)
		if err != nil {
			return telemetryx.Reason(err, "error-planning-scenario")
		}
		plans[i] = plan
	}

	if format, _ := cmd.Flags().GetString("format"); format == formatJSON {
		encoder := json.NewEncoder(cmd.OutOrStdout())
		encoder.SetIndent("", "  ")
		// scan commands have a single scan, only discover domain has several
		if len(plans) == 1 {
			return encoder.Encode(plans[0])
		}
		return encoder.Encode(plans)
	}

	for _, plan := range plans {
		if err := printPlan(cmd.OutOrStdout(), plan); err != nil {
			return err
		}
	}
	return nil
}

func printPlan(out io.Writer, plan *scan.Plan) error {
	w := tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)
	_, _ = fmt.Fprintf(w, "Target: %s\n\nMETHOD\tURL\tSECURITY SCHEME\n", plan.Target)
	for _, op := range plan.Operations {
		_, _ = fmt.Fprintf(w, "%s\t%s\t%s\n", op.Method, op.URL, op.SecurityScheme)
	}

	_, _ = fmt.Fprintln(w, "\nCHECK\tSEVERITY\tOPERATIONS")
	for _, check := range plan.Checks {
		_, _ = fmt.Fprintf(w, "%s\t%s\t%d\n", check.ID, check.Severity, len(check.Operations))
	}

	// one line per check and reason, however many operations share it
	type skip struct{ check, reason string }
	var skips []skip
	for _, outcome := range plan.Skipped {
		if s := (skip{outcome.CheckID, outcome.Reason}); !slices.Contains(skips, s) {
			skips = append(skips, s)
		}
	}
	if len(skips) > 0 {
		_, _ = fmt.Fprintln(w, "\nSKIPPED CHECK\tBECAUSE")
		for _, s := range skips {
			_, _ = fmt.Fprintf(w, "%s\t%s\n", s.check, strings.TrimSpace(s.reason))
		}
	}

	_, _ = fmt.Fprintf(w, "\nAbout %d requests would be sent.\n", plan.EstimatedRequests)
	return w.Flush()
}
