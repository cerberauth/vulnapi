package scan_test

import (
	"bytes"
	"io"
	"testing"

	"github.com/cerberauth/vulnapi/cmd/scan"
	internalCmd "github.com/cerberauth/vulnapi/internal/cmd"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func logs(t *testing.T, args ...string) string {
	t.Helper()
	var stderr bytes.Buffer
	command := scan.NewScanCmd()
	internalCmd.AddConfigFlags(command.PersistentFlags())
	command.SetOut(io.Discard)
	command.SetErr(&stderr)
	command.SetArgs(append([]string{"curl", newServer(t), "--rate", "1000/s", "--severity-threshold", "11", "--quiet", "--no-progress"}, args...))
	require.NoError(t, command.Execute())
	return stderr.String()
}

func TestVerboseScanTellsWhyChecksWereSkipped(t *testing.T) {
	output := logs(t, "--verbose", "-H", "Authorization: Bearer very-secret-token")

	assert.Contains(t, output, `msg="check completed"`)
	assert.Contains(t, output, "outcome=skipped")
	assert.Contains(t, output, "SKIPPED OR ERRORED BECAUSE")
	assert.NotContains(t, output, "very-secret-token")
	assert.NotContains(t, output, "msg=request")
}

func TestDebugScanRedactsCredentials(t *testing.T) {
	output := logs(t, "--debug", "--log-format", "json", "-H", "Authorization: Bearer very-secret-token")

	assert.Contains(t, output, `"msg":"request"`)
	assert.NotContains(t, output, "very-secret-token")
}

func TestScanIsQuietByDefault(t *testing.T) {
	assert.NotContains(t, logs(t), "check completed")
}
