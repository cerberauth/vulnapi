package scan_test

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/cerberauth/vulnapi/cmd/scan"
	internalCmd "github.com/cerberauth/vulnapi/internal/cmd"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func newServer(t *testing.T) string {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(server.Close)
	return server.URL
}

// execute runs a scan command without exiting on findings and returns the
// target of its report.
func execute(t *testing.T, args ...string) (string, error) {
	t.Helper()
	output := filepath.Join(t.TempDir(), "report.json")
	command := scan.NewScanCmd()
	internalCmd.AddConfigFlags(command.PersistentFlags())
	command.SetOut(io.Discard)
	command.SetErr(io.Discard)
	command.SetArgs(append(args, "--rate", "1000/s", "--severity-threshold", "11", "--quiet", "--no-progress", "--output", output))
	if err := command.Execute(); err != nil {
		return "", err
	}

	content, err := os.ReadFile(output)
	require.NoError(t, err)
	var report struct {
		Metadata struct {
			Target string `json:"target"`
		} `json:"metadata"`
	}
	require.NoError(t, json.Unmarshal(content, &report))
	return report.Metadata.Target, nil
}

func TestScanCommandsWriteAReport(t *testing.T) {
	url := newServer(t)
	document := filepath.Join(t.TempDir(), "openapi.yaml")
	require.NoError(t, os.WriteFile(document, []byte(`openapi: "3.0.3"
info: {title: test, version: "1"}
servers: [{url: "`+url+`"}]
paths:
  /:
    get:
      responses:
        "200": {description: ok}
`), 0o600))

	for name, args := range map[string][]string{
		"curl":    {"curl", url},
		"openapi": {"openapi", document, "--token-stdin=false"},
		"graphql": {"graphql", url},
	} {
		t.Run(name, func(t *testing.T) {
			target, err := execute(t, args...)

			require.NoError(t, err)
			assert.Contains(t, target, url)
		})
	}
}

func TestScanCommandsReturnErrors(t *testing.T) {
	t.Chdir(t.TempDir())
	for name, args := range map[string][]string{
		"no target":             {"curl"},
		"unreachable":           {"curl", "http://127.0.0.1:1"},
		"unknown scan":          {"graphql", newServer(t), "--scans", "nope"},
		"no document":           {"openapi", "missing.yaml", "--token-stdin=false"},
		"invalid short-circuit": {"curl", newServer(t), "--short-circuit", "maybe"},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := execute(t, args...)

			assert.Error(t, err)
		})
	}
}

func TestOpenAPIScanLoaderFlags(t *testing.T) {
	url := newServer(t)
	document := filepath.Join(t.TempDir(), "openapi.yaml")
	require.NoError(t, os.WriteFile(document, []byte(`openapi: "3.0.3"
servers: [{url: "`+url+`/a"}, {url: "`+url+`/b"}]
paths:
  /:
    get:
      responses:
        "200": {description: ok}
`), 0o600))
	openAPI := []string{"openapi", document, "--token-stdin=false"}

	target, err := execute(t, append(openAPI, "--server-index", "1", "--seed", "7", "--include-optional-params", "--allow-external-refs")...)
	require.NoError(t, err)
	assert.Contains(t, target, url+"/b")

	target, err = execute(t, openAPI...)
	require.NoError(t, err)
	assert.Contains(t, target, url+"/a")

	_, err = execute(t, append(openAPI, "--strict-spec")...)
	assert.ErrorContains(t, err, "invalid OpenAPI document")

	_, err = execute(t, append(openAPI, "--server-index", "2")...)
	assert.ErrorContains(t, err, "out of range")
}
