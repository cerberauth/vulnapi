package cmd

import (
	"context"
	"slices"
	"strings"
	"time"

	"github.com/cerberauth/reportx"
	"github.com/cerberauth/vulnapi/internal/request"
	"github.com/cerberauth/vulnapi/scan"
	"github.com/cerberauth/x/telemetryx"
	"github.com/spf13/cobra"
)

// BuildFunc configures client for the target of a command and returns the
// scans to run.
type BuildFunc func(ctx context.Context, client *request.Client) ([]*scan.Scan, error)

// RunE adapts run as the RunE of a scan command: its errors are printed by
// the caller of the root command, without the usage, and reported to telemetry
// with the reason they carry.
func RunE(run func(cmd *cobra.Command, args []string) error) func(cmd *cobra.Command, args []string) error {
	return func(cmd *cobra.Command, args []string) error {
		cmd.SilenceUsage, cmd.SilenceErrors = true, true
		return run(cmd, args)
	}
}

// RunScan runs the scans build returns, writes one report for them and exits
// with its ExitCode.
func RunScan(cmd *cobra.Command, options *Options, build BuildFunc) error {
	ctx := cmd.Context()

	client, err := NewHTTPClientFromCmd(cmd)
	if err != nil {
		return telemetryx.Reason(err, "invalid-client")
	}
	logger, err := newLogger(cmd)
	if err != nil {
		return telemetryx.Reason(err, "invalid-flags")
	}
	redactor := newRedactor(cmd)
	client.SetLogger(logger, redactor)
	options.Logger = logger

	if options.DryRun {
		// whatever tries to send a request fails instead
		client.Transport = dryRunTransport{}
	}

	scans, err := build(ctx, client)
	if err != nil {
		return err
	}
	if len(scans) == 0 {
		return nil
	}
	redactCredentials(redactor, client, scans)
	if options.DryRun {
		return writePlans(ctx, cmd, scans)
	}

	var callback scan.ScanOptions
	closeCallback, err := StartCallback(ctx, cmd, &callback)
	if err != nil {
		return telemetryx.Reason(err, "invalid-callback")
	}
	defer closeCallback()

	var reports []*reportx.Report
	var unknownScans []string
	for _, s := range scans {
		if len(scans) > 1 {
			cmd.PrintErrf("\nScanning %s\n", s.Operations[0].URL.String())
		}
		ApplyIntrusiveFlags(cmd, s.ScanOptions)
		s.Callback, s.CallbackWait = callback.Callback, callback.CallbackWait

		report, err := execute(ctx, s, !options.NoProgress)
		if err != nil {
			return telemetryx.Reason(err, "error-executing-scenario")
		}
		reports = append(reports, report)
		verbose, _ := cmd.Flags().GetBool("verbose")
		format, _ := cmd.Flags().GetString("log-format")
		if debug, _ := cmd.Flags().GetBool("debug"); (verbose || debug) && format != formatJSON {
			printNotRun(cmd.ErrOrStderr(), redactor, s.NotRun)
		}
		unknownScans = append(unknownScans, s.UnknownScans...)
	}

	slices.Sort(unknownScans)
	options.PrintUnknownScans(cmd, slices.Compact(unknownScans))
	PrintRetries(cmd, client)

	report := mergeReports(reports, options.ReportTarget)
	if err := WriteReport(ctx, cmd, report, options); err != nil {
		return telemetryx.Reason(err, "error-printing-report")
	}

	ExitIfFindings(cmd, report, options)
	return nil
}

func execute(ctx context.Context, s *scan.Scan, progress bool) (*reportx.Report, error) {
	callback := func(*scan.OperationScan) {}
	if progress {
		bar := NewProgressBar(len(s.GetOperationsScans()))
		defer func() { _ = bar.Finish() }()
		callback = func(*scan.OperationScan) { _ = bar.Add(1) }
	}
	report, _, err := s.Execute(ctx, callback)
	return report, err
}

// mergeReports gathers the reports of several scans into one, about target or,
// when empty, about all the targets of the scans.
func mergeReports(reports []*reportx.Report, target string) *reportx.Report {
	if len(reports) == 1 && target == "" {
		return reports[0]
	}

	merged := *reports[0]
	merged.Findings, merged.Errors, merged.Coverage = nil, nil, reportx.Coverage{}
	var targets []string
	var date time.Time
	for _, report := range reports {
		merged.Findings = append(merged.Findings, report.Findings...)
		merged.Errors = append(merged.Errors, report.Errors...)
		merged.Coverage.Run += report.Coverage.Run
		merged.Coverage.Skipped += report.Coverage.Skipped
		merged.Coverage.Errored += report.Coverage.Errored
		if !slices.Contains(targets, report.Target) {
			targets = append(targets, report.Target)
		}
		if date.IsZero() || report.ScanDate.Before(date) {
			date = report.ScanDate
		}
	}
	merged.ScanDate = date
	merged.Target = target
	if merged.Target == "" {
		merged.Target = strings.Join(targets, ", ")
	}
	return &merged
}
