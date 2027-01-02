package cmd

import (
	"fmt"
	"strings"

	"github.com/cerberauth/reportx"
	"github.com/cerberauth/x/reportx/harnessreport"
)

const (
	// ExitFindings is the exit status of a scan with findings at or above the
	// --fail-on level.
	ExitFindings = 1
	// ExitFailure is the exit status of a scan which could not run, or whose
	// checks errored when --fail-on-error is set.
	ExitFailure = 2

	// maxPrintedErrors bounds the check errors printed after a scan.
	maxPrintedErrors = 3

	// failOnNothing is above every CVSS score.
	failOnNothing = 11
)

// severityLevels maps a severity level to the lowest CVSS score it covers.
var severityLevels = map[string]float64{"low": 0.1, "medium": 4, "high": 7, "critical": 9}

// ParseFailOn returns the CVSS score of the --fail-on level.
func ParseFailOn(level string) (float64, error) {
	if level == "none" {
		return failOnNothing, nil
	}
	if score, ok := severityLevels[level]; ok {
		return score, nil
	}
	return 0, fmt.Errorf("--fail-on must be one of: none, low, medium, high, critical")
}

// ParseMinSeverity returns the CVSS score of the --min-severity level.
func ParseMinSeverity(level string) (float64, error) {
	if score, ok := severityLevels[level]; ok || level == "" {
		return score, nil
	}
	return 0, fmt.Errorf("--min-severity must be one of: low, medium, high, critical")
}

// ExitCode returns the exit status of the scan r reports: ExitFindings when a
// finding reaches the threshold, or any finding when the user selected the
// checks, ExitFailure when checks errored and options.FailOnError is set. The
// findings below --min-confidence do not count.
func ExitCode(r *reportx.Report, options *Options, scansFiltered bool) int {
	threshold := options.SeverityThreshold
	r, _ = harnessreport.TerminalView(r, options.minConfidence)
	if threshold < failOnNothing {
		if (scansFiltered && activeFindings(r) > 0) || (activeFindings(r) > 0 && highestCVSSScore(r) >= threshold) {
			return ExitFindings
		}
	}
	if options.FailOnError && len(r.Errors) > 0 {
		return ExitFailure
	}
	return 0
}

// errorSummary describes the check errors of r, empty when there is none.
func errorSummary(r *reportx.Report) string {
	if len(r.Errors) == 0 {
		return ""
	}
	var b strings.Builder
	fmt.Fprintf(&b, "Warning: %d check run(s) errored, the report is incomplete:", len(r.Errors))
	for i, e := range r.Errors {
		if i == maxPrintedErrors {
			fmt.Fprintf(&b, "\n  and %d more", len(r.Errors)-maxPrintedErrors)
			break
		}
		fmt.Fprintf(&b, "\n  %s: %s", e.CheckID, e.Message)
	}
	return b.String()
}
