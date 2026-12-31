package cmd_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"strings"
	"testing"

	"github.com/cerberauth/vulnapi/cmd"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const argsEnv = "VULNAPI_TEST_ARGS"

// TestMain runs the command line in the test binary itself when argsEnv is set,
// so the tests can observe its streams and exit status.
func TestMain(m *testing.M) {
	if args := os.Getenv(argsEnv); args != "" {
		os.Args = append([]string{"vulnapi"}, strings.Split(args, " ")...)
		cmd.Execute("test", "test", "test")
		os.Exit(0)
	}
	os.Exit(m.Run())
}

func run(t *testing.T, args ...string) (stdout string, stderr string, code int) {
	t.Helper()
	c := exec.Command(os.Args[0]) //nolint:gosec // the test binary
	c.Env = append(os.Environ(), argsEnv+"="+strings.Join(append(args, "--sqa-opt-out"), " "))
	c.Dir = t.TempDir()
	var out, errOut bytes.Buffer
	c.Stdout, c.Stderr = &out, &errOut
	err := c.Run()
	var exit *exec.ExitError
	if err != nil && !errors.As(err, &exit) {
		require.NoError(t, err)
	}
	return out.String(), errOut.String(), c.ProcessState.ExitCode()
}

func server(t *testing.T) string {
	t.Helper()
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(s.Close)
	return s.URL
}

func TestExitStatus(t *testing.T) {
	url := server(t)
	scanCurl := []string{"scan", "curl", url, "--rate", "1000/s", "--no-progress"}

	_, stderr, code := run(t, append(scanCurl, "--fail-on", "none")...)
	assert.Equal(t, 0, code, stderr)

	_, stderr, code = run(t, append(scanCurl, "--fail-on", "low")...)
	assert.Equal(t, 1, code, stderr)

	_, stderr, code = run(t, "scan", "curl", "http://127.0.0.1:1")
	assert.Equal(t, 2, code, stderr)

	_, stderr, code = run(t, "discover", "api", url, "--unknown-flag")
	assert.Equal(t, 2, code, stderr)

	_, stderr, code = run(t, "discover", "api", url, "--rate", "1000/s", "--no-progress", "--fail-on", "none")
	assert.Equal(t, 0, code, stderr)
}

func TestMinSeverityOnlyNarrowsTheTerminalView(t *testing.T) {
	url := server(t)
	output := t.TempDir() + "/report.json"

	stdout, stderr, _ := run(t, "scan", "curl", url, "--rate", "1000/s", "--no-progress", "--min-severity", "critical", "--output", output)

	assert.NotContains(t, stdout, "Referrer", stderr)
	content, err := os.ReadFile(output)
	require.NoError(t, err)
	assert.Contains(t, string(content), "referrer_policy")
}

func TestVersionJSON(t *testing.T) {
	stdout, stderr, code := run(t, "version", "--format", "json")

	require.Equal(t, 0, code, stderr)
	var version map[string]string
	require.NoError(t, json.Unmarshal([]byte(stdout), &version), stdout)
	assert.Equal(t, map[string]string{"version": "test", "commit": "test", "date": "test"}, version)
}
