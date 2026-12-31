package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestRun(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("X-Debug", "1")
	}))
	defer server.Close()

	report, err := run(t.Context(), server.URL)

	require.NoError(t, err)
	var out strings.Builder
	printFindings(&out, report)
	assert.Contains(t, out.String(), "example.debug_header")
	assert.Contains(t, out.String(), "misconfiguration.http_headers_csp_missing")
	assert.NotContains(t, out.String(), "jwt.")
}

func TestRunInvalidTarget(t *testing.T) {
	_, err := run(t.Context(), "://invalid")
	assert.Error(t, err)
}
