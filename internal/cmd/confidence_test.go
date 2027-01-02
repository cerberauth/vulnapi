package cmd_test

import (
	"bytes"
	"context"
	"io"
	"os"
	"testing"

	"github.com/cerberauth/reportx"
	"github.com/cerberauth/vulnapi/internal/cmd"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func tentativeReport(t *testing.T) *reportx.Report {
	t.Helper()
	r, err := reportx.NewBuilder().
		Tool("vulnapi", "test").
		Target("http://localhost:8080").
		Findings([]reportx.Finding{{
			ID:          "broken_authorization.object_replay",
			Title:       "Broken Object Level Authorization",
			Severity:    reportx.SeverityHigh,
			Confidence:  reportx.ConfidenceTentative,
			CVSS40Score: 7.1,
			Status:      reportx.StatusActive,
		}}).
		Build(context.Background())
	require.NoError(t, err)
	return r
}

func TestExitCodeAppliesMinConfidence(t *testing.T) {
	t.Chdir(t.TempDir())
	cases := []struct {
		args []string
		want int
	}{
		{want: 0},
		{args: []string{"--min-confidence", "tentative"}, want: cmd.ExitFindings},
		{args: []string{"--scans", "broken_authorization.object_replay"}, want: cmd.ExitFindings},
		{args: []string{"--scans", "broken_authorization.object_replay", "--min-confidence", "firm"}, want: 0},
		{args: []string{"--scans", ""}, want: 0},
	}
	for _, tc := range cases {
		c, options, err := resolveSettings(t, tc.args...)
		require.NoError(t, err)
		assert.Equal(t, tc.want, cmd.ExitCode(tentativeReport(t), options, options.ScansFiltered(c)), tc.args)
	}

	_, _, err := resolveSettings(t, "--min-confidence", "certain")
	assert.Error(t, err)
}

func TestMinConfidenceFromConfig(t *testing.T) {
	path := writeConfig(t, t.TempDir(), "vulnapi.yaml", "version: 1\nreport:\n  minConfidence: tentative\n")
	cases := []struct {
		args []string
		want int
	}{
		{want: cmd.ExitFindings},
		{args: []string{"--min-confidence", "firm"}, want: 0},
		{args: []string{"--scans", "broken_authorization.object_replay"}, want: cmd.ExitFindings},
	}
	for _, tc := range cases {
		c, options, err := resolveSettings(t, append([]string{"--config", path}, tc.args...)...)
		require.NoError(t, err)
		assert.Equal(t, tc.want, cmd.ExitCode(tentativeReport(t), options, options.ScansFiltered(c)), tc.args)
	}

	invalid := writeConfig(t, t.TempDir(), "vulnapi.yaml", "version: 1\nreport:\n  minConfidence: certain\n")
	_, _, err := resolveSettings(t, "--config", invalid)
	assert.ErrorContains(t, err, "minConfidence")
}

func TestWriteReportHidesTentativeFindingsFromTheTerminal(t *testing.T) {
	t.Chdir(t.TempDir())
	c, options, err := resolveSettings(t)
	require.NoError(t, err)

	stdout := os.Stdout
	reader, writer, err := os.Pipe()
	require.NoError(t, err)
	os.Stdout = writer
	output := make(chan []byte)
	go func() {
		content, _ := io.ReadAll(reader)
		output <- content
	}()
	var errOutput bytes.Buffer
	c.SetErr(&errOutput)
	writeErr := cmd.WriteReport(context.Background(), c, tentativeReport(t), options)
	os.Stdout = stdout
	require.NoError(t, writer.Close())
	require.NoError(t, writeErr)

	shown := string(<-output)
	assert.NotContains(t, shown, "Broken Object Level Authorization")
	assert.Contains(t, shown, "Success: No issue detected!")
	assert.Contains(t, shown, "1 finding below firm confidence hidden, show with --min-confidence tentative")
}

func TestMinConfidenceFromConfigEnvironment(t *testing.T) {
	path := writeConfig(t, t.TempDir(), "vulnapi.yaml", "version: 1\nreport:\n  minConfidence: confirmed\nenvironments:\n  staging:\n    report:\n      minConfidence: tentative\n")
	c, options, err := resolveSettings(t, "--config", path, "--env", "staging")
	require.NoError(t, err)
	assert.Equal(t, cmd.ExitFindings, cmd.ExitCode(tentativeReport(t), options, options.ScansFiltered(c)))
}
