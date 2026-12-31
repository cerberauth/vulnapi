package cmd_test

import (
	"testing"

	"github.com/cerberauth/harnessx"
	"github.com/cerberauth/vulnapi/internal/cmd"
	"github.com/spf13/cobra"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func newOptionsCmd(t *testing.T, args ...string) (*cobra.Command, *cmd.Options) {
	t.Helper()
	c := &cobra.Command{Use: "test", Run: func(*cobra.Command, []string) {}}
	cmd.RegisterClientFlags(c)
	options := cmd.RegisterFlags(c)
	require.NoError(t, c.ParseFlags(args))
	return c, options
}

func TestRegisterFlagsDefaults(t *testing.T) {
	c, options := newOptionsCmd(t)
	require.NoError(t, options.Validate(c))

	format, _ := c.Flags().GetString("format")
	assert.Equal(t, "terminal", format)
	assert.Empty(t, options.IncludeScans)
	assert.Empty(t, options.ExcludeScans)
	assert.False(t, options.NoProgress)
	assert.False(t, options.AllowUnsafeMethods)
	assert.Equal(t, float64(1), options.SeverityThreshold)
	assert.Equal(t, harnessx.ShortCircuitOff, options.ShortCircuit)
}

func TestRegisterFlagsDoesNotShareValues(t *testing.T) {
	first, firstOptions := newOptionsCmd(t, "--scans=scan1", "--scans=", "--scans=scan2", "--no-progress", "--severity-threshold=5", "--allow-unsafe-methods", "--jwt-secret=secret")
	second, secondOptions := newOptionsCmd(t, "--exclude-scans=scan3")
	require.NoError(t, firstOptions.Validate(first))
	require.NoError(t, secondOptions.Validate(second))

	assert.Equal(t, []string{"scan1", "scan2"}, firstOptions.IncludeScans)
	assert.True(t, firstOptions.NoProgress)
	assert.True(t, firstOptions.AllowUnsafeMethods)
	assert.Equal(t, float64(5), firstOptions.SeverityThreshold)
	assert.Equal(t, "secret", firstOptions.ScanOptions().JWT.HMACSecret)

	assert.Empty(t, secondOptions.IncludeScans)
	assert.Equal(t, []string{"scan3"}, secondOptions.ExcludeScans)
	assert.False(t, secondOptions.NoProgress)
	assert.False(t, secondOptions.AllowUnsafeMethods)
	assert.Equal(t, float64(1), secondOptions.SeverityThreshold)
	assert.Empty(t, secondOptions.ScanOptions().JWT.HMACSecret)
}

func TestValidateRejectsUnknownShortCircuit(t *testing.T) {
	c, options := newOptionsCmd(t, "--short-circuit=maybe")

	assert.ErrorContains(t, options.Validate(c), "--short-circuit")
}
