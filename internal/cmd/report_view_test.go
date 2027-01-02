package cmd

import (
	"testing"

	"github.com/cerberauth/reportx"
	"github.com/spf13/cobra"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestErrorSummary(t *testing.T) {
	assert.Empty(t, errorSummary(&reportx.Report{}))

	errored := []reportx.ScanError{{CheckID: "a", Message: "boom"}, {CheckID: "b"}, {CheckID: "c"}, {CheckID: "d"}}
	summary := errorSummary(&reportx.Report{Errors: errored})

	assert.Contains(t, summary, "4 check run(s) errored")
	assert.Contains(t, summary, "a: boom")
	assert.Contains(t, summary, "and 1 more")
	assert.NotContains(t, summary, "d:")
}

func TestAtLeastLeavesTheReportUnchanged(t *testing.T) {
	report := &reportx.Report{Findings: []reportx.Finding{{ID: "low", CVSS40Score: 2}, {ID: "high", CVSS40Score: 8}}}

	view := atLeast(report, 7)

	assert.Equal(t, []reportx.Finding{{ID: "high", CVSS40Score: 8}}, view.Findings)
	assert.Len(t, report.Findings, 2)
}

func TestMinSeverityViewAndCheckErrors(t *testing.T) {
	c := &cobra.Command{}
	options := RegisterFlags(c)
	require.NoError(t, c.ParseFlags([]string{"--min-severity", "high", "--no-color"}))
	require.NoError(t, options.Validate(c))

	require.NoError(t, WriteReport(t.Context(), c, &reportx.Report{Errors: []reportx.ScanError{{CheckID: "a"}}}, options))
}

func TestWriteReportHidesFindingsBelowMinConfidence(t *testing.T) {
	c := &cobra.Command{}
	options := RegisterFlags(c)
	require.NoError(t, c.ParseFlags([]string{"--no-color"}))
	require.NoError(t, options.Resolve(c))

	r := &reportx.Report{Findings: []reportx.Finding{{ID: "a", Confidence: reportx.ConfidenceTentative, Status: reportx.StatusActive}}}
	require.NoError(t, WriteReport(t.Context(), c, r, options))
	assert.Len(t, r.Findings, 1)
}
