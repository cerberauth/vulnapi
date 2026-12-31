package cmd

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/cerberauth/harnessx"
	"github.com/cerberauth/reportx"
	"github.com/cerberauth/vulnapi/internal/request"
	"github.com/cerberauth/vulnapi/scan"
	"github.com/cerberauth/vulnapi/scenario"
	"github.com/spf13/cobra"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestMergeReports(t *testing.T) {
	first := &reportx.Report{Target: "https://a.example.com", ScanDate: time.Unix(20, 0), Findings: []reportx.Finding{{ID: "a"}}, Coverage: reportx.Coverage{Run: 1, Skipped: 2}}
	second := &reportx.Report{Target: "https://b.example.com", ScanDate: time.Unix(10, 0), Findings: []reportx.Finding{{ID: "b"}}, Errors: []reportx.ScanError{{CheckID: "c"}}, Coverage: reportx.Coverage{Run: 3, Errored: 1}}

	assert.Same(t, first, mergeReports([]*reportx.Report{first}, ""))

	merged := mergeReports([]*reportx.Report{first, second}, "")
	assert.Equal(t, "https://a.example.com, https://b.example.com", merged.Target)
	assert.Equal(t, time.Unix(10, 0), merged.ScanDate)
	assert.Equal(t, []reportx.Finding{{ID: "a"}, {ID: "b"}}, merged.Findings)
	assert.Equal(t, []reportx.ScanError{{CheckID: "c"}}, merged.Errors)
	assert.Equal(t, reportx.Coverage{Run: 4, Skipped: 2, Errored: 1}, merged.Coverage)

	assert.Equal(t, "example.com", mergeReports([]*reportx.Report{first, second}, "example.com").Target)
}

func TestRunScanWritesOneReportForAllScans(t *testing.T) {
	server := httptest.NewServer(http.NotFoundHandler())
	defer server.Close()
	output := filepath.Join(t.TempDir(), "report.json")

	var options *Options
	command := &cobra.Command{Use: "test", RunE: RunE(func(cmd *cobra.Command, _ []string) error {
		if err := options.Validate(cmd); err != nil {
			return err
		}
		options.ReportTarget = "example.com"
		return RunScan(cmd, options, func(ctx context.Context, client *request.Client) ([]*scan.Scan, error) {
			target, err := url.Parse(server.URL)
			if err != nil {
				return nil, err
			}
			scanOptions := options.ScanOptions()
			scanOptions.IncludeScans = []string{"discover.healthcheck"}
			var scans []*scan.Scan
			for range 2 {
				s, err := scenario.NewDiscoverAPIScan(ctx, harnessx.New(), http.MethodGet, target, client, scanOptions)
				if err != nil {
					return nil, err
				}
				scans = append(scans, s)
			}
			return scans, nil
		})
	})}
	RegisterClientFlags(command)
	options = RegisterFlags(command)
	command.SetErr(io.Discard)
	command.SetArgs([]string{"--rate", "1000/s", "--severity-threshold", "11", "--quiet", "--output", output})

	require.NoError(t, command.Execute())

	content, err := os.ReadFile(output)
	require.NoError(t, err)
	assert.Contains(t, string(content), "example.com")
}
