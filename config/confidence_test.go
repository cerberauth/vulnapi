package config_test

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/cerberauth/vulnapi/config"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func loadReportConfig(t *testing.T, content string) (*config.Config, error) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "vulnapi.yaml")
	require.NoError(t, os.WriteFile(path, []byte(content), 0o600))
	return config.Load(path)
}

func TestReportMinConfidence(t *testing.T) {
	c, err := loadReportConfig(t, `version: 1
report:
  minConfidence: firm
environments:
  production:
    report:
      minConfidence: confirmed
`)
	require.NoError(t, err)
	assert.Equal(t, "firm", c.Report.MinConfidence)

	production, err := c.WithEnvironment("production")
	require.NoError(t, err)
	assert.Equal(t, "confirmed", production.Report.MinConfidence)

	_, err = loadReportConfig(t, "version: 1\nreport:\n  minConfidence: sure\n")
	assert.ErrorContains(t, err, `report.minConfidence: unknown confidence "sure"`)
}
