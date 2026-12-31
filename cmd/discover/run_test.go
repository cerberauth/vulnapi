package discover_test

import (
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/cerberauth/vulnapi/cmd/discover"
	internalCmd "github.com/cerberauth/vulnapi/internal/cmd"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func execute(args ...string) error {
	command := discover.NewDiscoverCmd()
	internalCmd.AddConfigFlags(command.PersistentFlags())
	command.SetOut(io.Discard)
	command.SetErr(io.Discard)
	command.SetArgs(append(args, "--rate", "1000/s", "--severity-threshold", "11", "--quiet", "--no-progress"))
	return command.Execute()
}

func TestDiscoverAPIWritesAReport(t *testing.T) {
	server := httptest.NewServer(http.NotFoundHandler())
	defer server.Close()
	output := filepath.Join(t.TempDir(), "report.json")

	require.NoError(t, execute("api", server.URL, "--output", output))

	content, err := os.ReadFile(output)
	require.NoError(t, err)
	assert.Contains(t, string(content), server.URL)
}

func TestDiscoverAPIReturnsErrors(t *testing.T) {
	assert.Error(t, execute("api", ""))
	assert.Error(t, execute("api", "http://127.0.0.1:1"))
}

func TestDryRun(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Errorf("dry run sent %s %s", r.Method, r.URL)
	}))
	defer server.Close()

	require.NoError(t, execute("api", server.URL, "--dry-run"))
	require.NoError(t, execute("domain", "example.invalid", "--dry-run", "--format", "json"))
}
