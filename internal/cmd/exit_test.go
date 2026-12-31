package cmd_test

import (
	"testing"

	"github.com/cerberauth/reportx"
	"github.com/cerberauth/vulnapi/internal/cmd"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestExitCode(t *testing.T) {
	finding := func(score float64) []reportx.Finding {
		return []reportx.Finding{{ID: "check", CVSS40Score: score, Status: reportx.StatusActive}}
	}
	errored := []reportx.ScanError{{CheckID: "check", Message: "boom"}}

	tests := []struct {
		name          string
		report        reportx.Report
		options       cmd.Options
		scansFiltered bool
		want          int
	}{
		{"clean", reportx.Report{}, cmd.Options{SeverityThreshold: 1}, false, 0},
		{"below the threshold", reportx.Report{Findings: finding(0.5)}, cmd.Options{SeverityThreshold: 1}, false, 0},
		{"at the threshold", reportx.Report{Findings: finding(7)}, cmd.Options{SeverityThreshold: 7}, false, cmd.ExitFindings},
		{"selected checks", reportx.Report{Findings: finding(0)}, cmd.Options{SeverityThreshold: 7}, true, cmd.ExitFindings},
		{"fail on none", reportx.Report{Findings: finding(10)}, cmd.Options{SeverityThreshold: 11}, true, 0},
		{"errored", reportx.Report{Errors: errored}, cmd.Options{SeverityThreshold: 1}, false, 0},
		{"errored with fail on error", reportx.Report{Errors: errored}, cmd.Options{SeverityThreshold: 1, FailOnError: true}, false, cmd.ExitFailure},
		{"errored with findings", reportx.Report{Errors: errored, Findings: finding(9)}, cmd.Options{SeverityThreshold: 1, FailOnError: true}, false, cmd.ExitFindings},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, cmd.ExitCode(&tt.report, &tt.options, tt.scansFiltered))
		})
	}
}

func TestFailOnAndMinSeverity(t *testing.T) {
	c, options := newOptionsCmd(t, "--fail-on=high")
	require.NoError(t, options.Validate(c))
	assert.Equal(t, float64(7), options.SeverityThreshold)

	for _, args := range [][]string{{"--fail-on=severe"}, {"--min-severity=none"}, {"--fail-on=low", "--severity-threshold=3"}} {
		c, options := newOptionsCmd(t, args...)
		assert.Error(t, options.Validate(c), args)
	}
}
