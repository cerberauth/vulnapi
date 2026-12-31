package scan_test

import (
	"bytes"
	"encoding/json"
	"flag"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"

	"github.com/cerberauth/vulnapi/cmd/scan"
	internalCmd "github.com/cerberauth/vulnapi/internal/cmd"
	vulnapiscan "github.com/cerberauth/vulnapi/scan"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

var update = flag.Bool("update", false, "update the golden files")

func dryRun(t *testing.T, args ...string) (string, error) {
	t.Helper()
	var stdout bytes.Buffer
	command := scan.NewScanCmd()
	internalCmd.AddConfigFlags(command.PersistentFlags())
	command.SetOut(&stdout)
	command.SetErr(io.Discard)
	command.SetArgs(append(args, "--dry-run"))
	err := command.Execute()
	return stdout.String(), err
}

func TestDryRunSendsNoRequest(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Errorf("dry run sent %s %s", r.Method, r.URL)
	}))
	defer server.Close()

	for name, args := range map[string][]string{
		"curl":    {"curl", server.URL, "-H", "Authorization: Bearer eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiIxIn0.c2ln"},
		"graphql": {"graphql", server.URL, "--jwt-public-key", server.URL + "/key"},
		"openapi": {"openapi", "testdata/plan.yaml", "--server-url", server.URL, "--token-stdin=false", "--client-id", "id", "--client-secret", "secret", "--token-url", server.URL + "/token", "--callback-url", server.URL},
	} {
		t.Run(name, func(t *testing.T) {
			out, err := dryRun(t, args...)

			require.NoError(t, err)
			assert.Contains(t, out, "SECURITY SCHEME")
			assert.Contains(t, out, "requests would be sent")
		})
	}
}

func TestDryRunJSONPlan(t *testing.T) {
	out, err := dryRun(t, "openapi", "testdata/plan.yaml", "--format", "json", "--security-schemes", "bearer=eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.c2ln", "--token-stdin=false",
		"--scans", "jwt.alg_none", "--scans", "jwt.expired_accepted", "--scans", "misconfiguration.http_headers_hsts_missing")
	require.NoError(t, err)

	const golden = "testdata/plan.json"
	if *update {
		require.NoError(t, os.WriteFile(golden, []byte(out), 0o600))
	}
	expected, err := os.ReadFile(golden)
	require.NoError(t, err)
	assert.JSONEq(t, string(expected), out, "run go test ./cmd/scan -update")
}

func TestOperationFilters(t *testing.T) {
	plan := func(args ...string) ([]string, error) {
		out, err := dryRun(t, append([]string{"openapi", "testdata/plan.yaml", "--format", "json", "--token-stdin=false"}, args...)...)
		if err != nil {
			return nil, err
		}
		var p vulnapiscan.Plan
		require.NoError(t, json.Unmarshal([]byte(out), &p))
		var operations []string
		for _, op := range p.Operations {
			operations = append(operations, op.Method)
		}
		return operations, nil
	}

	for name, tt := range map[string]struct {
		args []string
		want []string
	}{
		"path":                  {[]string{"--include-path", "/users/**"}, []string{"GET"}},
		"excluded path":         {[]string{"--exclude-path", "/users/*"}, []string{"POST"}},
		"tags are alternatives": {[]string{"--tag", "users", "--tag", "books"}, []string{"POST", "GET"}},
		"operation id":          {[]string{"--operation-id", "createBook"}, []string{"POST"}},
		"method":                {[]string{"--method", "get"}, []string{"GET"}},
		"kinds are combined":    {[]string{"--tag", "users", "--tag", "books", "--method", "post"}, []string{"POST"}},
		"exclusion wins":        {[]string{"--include-path", "/**", "--exclude-path", "/books"}, []string{"GET"}},
	} {
		t.Run(name, func(t *testing.T) {
			operations, err := plan(tt.args...)

			require.NoError(t, err)
			assert.Equal(t, tt.want, operations)
		})
	}

	_, err := plan("--tag", "users", "--tag", "nope")
	assert.ErrorContains(t, err, "no operation matches --tag nope")
	_, err = plan("--method", "get", "--exclude-path", "/users/*")
	assert.ErrorContains(t, err, "no operation matches the operation filters")
}
