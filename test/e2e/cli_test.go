// Package e2e runs the root command against a stub server and compares what it
// prints with golden files: go test ./test/e2e -update regenerates them.
package e2e_test

import (
	"encoding/json"
	"flag"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/cerberauth/vulnapi/cmd"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

var update = flag.Bool("update", false, "update the golden files")

var (
	hostPattern = regexp.MustCompile(`127\.0\.0\.1:\d+`)
	missingPattern = regexp.MustCompile(`proxyaudit-[0-9a-f]{16}`)
	datePattern = regexp.MustCompile(`\d{4}-\d{2}-\d{2}([ T]\d{2}:\d{2}(:\d{2})?(\.\d+)?(Z|[+-]\d{2}:\d{2}| UTC)?)?`)
	// volatileFields change from a run to another
	volatileFields = []string{"scan_date", "first_seen", "last_seen", "fingerprint_hash", "attempt_id", "evidence", "version"}
)

func stubServer(t *testing.T) string {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/health":
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"status":"UP"}`)
		case r.URL.Path == "/graphql":
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"data":{"__schema":{"queryType":{"name":"Query"},"types":[]}}}`)
		case r.URL.Path == "/" || r.URL.Path == "/users":
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{}`)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(server.Close)
	return server.URL
}

// run runs the root command and returns what it writes to stdout.
func run(t *testing.T, args ...string) string {
	t.Helper()
	reader, writer, err := os.Pipe()
	require.NoError(t, err)
	stdout := os.Stdout
	os.Stdout = writer
	defer func() { os.Stdout = stdout }()

	output := make(chan []byte)
	go func() {
		content, _ := io.ReadAll(reader)
		output <- content
	}()

	root := cmd.NewRootCmd("test", "test", "test")
	root.SetErr(io.Discard)
	root.SetArgs(append(args, "--sqa-opt-out"))
	require.NoError(t, root.Execute())
	require.NoError(t, writer.Close())
	return string(<-output)
}

func normalize(value interface{}) {
	switch v := value.(type) {
	case map[string]interface{}:
		for _, name := range volatileFields {
			delete(v, name)
		}
		for _, child := range v {
			normalize(child)
		}
	case []interface{}:
		for _, child := range v {
			normalize(child)
		}
		// findings come in the order checks complete
		slices.SortFunc(v, func(a, b interface{}) int {
			x, _ := json.Marshal(a)
			y, _ := json.Marshal(b)
			return strings.Compare(string(x), string(y))
		})
	}
}

func golden(t *testing.T, name string, output string) {
	t.Helper()
	output = missingPattern.ReplaceAllString(datePattern.ReplaceAllString(hostPattern.ReplaceAllString(output, "stub"), "DATE"), "proxyaudit-MISSING")
	if strings.HasSuffix(name, ".json") {
		var report interface{}
		require.NoError(t, json.Unmarshal([]byte(output[strings.Index(output, "{"):]), &report), output)
		normalize(report)
		content, err := json.MarshalIndent(report, "", "  ")
		require.NoError(t, err)
		output = string(content) + "\n"
	}

	path := filepath.Join("testdata", name)
	if *update {
		require.NoError(t, os.WriteFile(path, []byte(output), 0o600))
	}
	expected, err := os.ReadFile(path)
	require.NoError(t, err)
	assert.Equal(t, string(expected), output, "run go test ./test/e2e -update")
}

func TestCLIOutput(t *testing.T) {
	url := stubServer(t)
	document := filepath.Join(t.TempDir(), "openapi.yaml")
	require.NoError(t, os.WriteFile(document, []byte(`openapi: "3.0.3"
info: {title: test, version: "1"}
servers: [{url: "`+url+`"}]
paths:
  /users:
    get:
      responses:
        "200": {description: ok}
`), 0o600))

	// a single check per command keeps the terminal report in a stable order
	commands := map[string][]string{
		"scan_curl":    {"scan", "curl", url, "--scans", "misconfiguration.http_headers_csp_missing"},
		"scan_openapi": {"scan", "openapi", document, "--token-stdin=false", "--scans", "misconfiguration.http_headers_content_options_missing"},
		"scan_graphql": {"scan", "graphql", url + "/graphql", "--scans", "graphql.introspection_enabled"},
		"discover_api": {"discover", "api", url, "--scans", "discover.healthcheck"},
	}

	// commands write to the process streams, so they cannot run in parallel
	for name, args := range commands {
		for format, extension := range map[string]string{"json": ".json", "terminal": ".txt"} {
			t.Run(name+"/"+format, func(t *testing.T) {
				output := run(t, append(args, "--format", format, "--no-color", "--no-progress", "--rate", "1000/s", "--fail-on", "none")...)

				golden(t, name+extension, output)
			})
		}
	}
}
