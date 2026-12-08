package cmd_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/cerberauth/reportx"
	"github.com/cerberauth/vulnapi/internal/cmd"
	"github.com/spf13/cobra"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func newReportCmd(t *testing.T, args ...string) *cobra.Command {
	t.Helper()
	c := &cobra.Command{Use: "test", Run: func(*cobra.Command, []string) {}}
	cmd.AddCommonArgs(c)
	require.NoError(t, c.ParseFlags(args))
	return c
}

func newReport(t *testing.T) *reportx.Report {
	t.Helper()
	r, err := reportx.NewBuilder().
		Tool("vulnapi", "test").
		Target("http://localhost:8080").
		Findings([]reportx.Finding{{
			ID:       "jwt.alg_none",
			Title:    "JWT Algorithm None",
			Severity: reportx.SeverityHigh,
			Status:   reportx.StatusActive,
		}}).
		Build(context.Background())
	require.NoError(t, err)
	return r
}

func TestWriteReport_OutputFileUsesOutputFormat(t *testing.T) {
	output := filepath.Join(t.TempDir(), "report.json")
	c := newReportCmd(t, "--quiet", "--output", output, "--output-format", "json")

	require.NoError(t, cmd.WriteReport(context.Background(), c, newReport(t), nil))

	content, err := os.ReadFile(output)
	require.NoError(t, err)
	var report struct {
		Findings []struct {
			Title string `json:"title"`
		} `json:"findings"`
	}
	require.NoError(t, json.Unmarshal(content, &report), "the --output file must be JSON, not the terminal report")
	require.Len(t, report.Findings, 1)
	assert.Equal(t, "JWT Algorithm None", report.Findings[0].Title)
}

func TestWriteReport_OutputFileSarif(t *testing.T) {
	output := filepath.Join(t.TempDir(), "report.sarif.json")
	c := newReportCmd(t, "--quiet", "--output", output, "--output-format", "sarif")

	require.NoError(t, cmd.WriteReport(context.Background(), c, newReport(t), nil))

	content, err := os.ReadFile(output)
	require.NoError(t, err)
	var sarif struct {
		Version string `json:"version"`
	}
	require.NoError(t, json.Unmarshal(content, &sarif))
	assert.Equal(t, "2.1.0", sarif.Version)
}

func TestWriteReport_KeepsTerminalReportOnStdoutWithOutputFile(t *testing.T) {
	output := filepath.Join(t.TempDir(), "report.json")
	c := newReportCmd(t, "--no-color", "--output", output, "--output-format", "json")

	stdout := captureStdout(t, func() {
		require.NoError(t, cmd.WriteReport(context.Background(), c, newReport(t), nil))
	})

	assert.Contains(t, stdout, "JWT Algorithm None")
	content, err := os.ReadFile(output)
	require.NoError(t, err)
	assert.True(t, json.Valid(content))
}

func captureStdout(t *testing.T, fn func()) string {
	t.Helper()
	r, w, err := os.Pipe()
	require.NoError(t, err)
	stdout := os.Stdout
	os.Stdout = w
	defer func() { os.Stdout = stdout }()

	fn()

	require.NoError(t, w.Close())
	content, err := io.ReadAll(r)
	require.NoError(t, err)
	return string(content)
}

func TestWriteReport_StdoutIsOnlyTheReport(t *testing.T) {
	c := newReportCmd(t, "--format", "json")

	stdout, stderr := captureReport(t, c, newReport(t))

	require.True(t, strings.HasPrefix(stdout, "{"), "stdout must start with the JSON report, got: %q", stdout)
	var report struct {
		Findings []struct {
			Title string `json:"title"`
		} `json:"findings"`
	}
	require.NoError(t, json.Unmarshal([]byte(stdout), &report), "stdout must be a single JSON document, got: %q", stdout)
	require.Len(t, report.Findings, 1)
	assert.Equal(t, "JWT Algorithm None", report.Findings[0].Title)
	assert.Empty(t, stderr, "machine-readable formats must not print a status banner")
}

func TestWriteReport_TerminalStatusBannerUsesStderr(t *testing.T) {
	tests := []struct {
		name   string
		score  float64
		status reportx.Status
		want   string
	}{
		{name: "inactive findings do not affect the banner", score: 9.0, status: reportx.StatusAcceptedRisk, want: "Success: No issue detected!"},
		{name: "warning below 7.0", score: 6.9, want: "Warning: There are some issues. It's advised to take action."},
		{name: "error at 7.0", score: 7.0, want: "Error: There are some high-risk issues. It's advised to take immediate action."},
	}

	for _, formatName := range []string{"terminal", "text", "plain"} {
		for _, tt := range tests {
			t.Run(formatName+"/"+tt.name, func(t *testing.T) {
				c := newReportCmd(t, "--format", formatName)
				r := newReport(t)
				r.Findings[0].CVSS40Score = tt.score
				r.Findings[0].Status = tt.status

				stdout, stderr := captureReport(t, c, r)

				assert.NotContains(t, stdout, tt.want, "the status banner must not contaminate the report")
				assert.Equal(t, tt.want+"\n", stderr)
			})
		}
	}
}

func TestWriteReport_MachineFormatsDoNotPrintStatusBanner(t *testing.T) {
	banners := []string{
		"Success: No issue detected!",
		"Warning: There are some issues.",
		"Error: There are some high-risk issues.",
	}
	scenarios := []struct {
		name   string
		score  float64
		status reportx.Status
	}{
		{name: "no active findings", score: 9.0, status: reportx.StatusAcceptedRisk},
		{name: "high-risk finding", score: 7.0, status: reportx.StatusActive},
	}

	for _, format := range []string{"json", "yaml", "sarif"} {
		for _, sc := range scenarios {
			t.Run(format+"/"+sc.name, func(t *testing.T) {
				c := newReportCmd(t, "--format", format)
				r := newReport(t)
				r.Findings[0].CVSS40Score = sc.score
				r.Findings[0].Status = sc.status

				stdout, stderr := captureReport(t, c, r)

				assert.NotEmpty(t, stdout, "the report must still be written to stdout")
				assert.Empty(t, stderr, "machine-readable formats must not print a status banner")
				for _, banner := range banners {
					assert.NotContains(t, stdout, banner)
				}
			})
		}
	}
}

func captureReport(t *testing.T, c *cobra.Command, r *reportx.Report) (string, string) {
	t.Helper()
	var stderr bytes.Buffer
	c.SetErr(&stderr)
	stdout := captureStdout(t, func() {
		require.NoError(t, cmd.WriteReport(context.Background(), c, r, nil))
	})
	return stdout, stderr.String()
}
