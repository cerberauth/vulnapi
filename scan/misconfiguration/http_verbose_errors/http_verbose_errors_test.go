package httpverboseerrors_test

import (
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"testing"

	"github.com/cerberauth/harnessx"
	"github.com/cerberauth/vulnapi/internal/finding"
	"github.com/cerberauth/vulnapi/internal/operation"
	"github.com/cerberauth/vulnapi/scan"
	httpverboseerrors "github.com/cerberauth/vulnapi/scan/misconfiguration/http_verbose_errors"
	"github.com/getkin/kin-openapi/openapi3"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type received struct{ method, uri, body string }

// serve answers every request with body and records them.
func serve(t *testing.T, body []byte) (*httptest.Server, func() []received) {
	t.Helper()
	var mu sync.Mutex
	var requests []received
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sent, _ := io.ReadAll(r.Body)
		mu.Lock()
		requests = append(requests, received{r.Method, r.URL.RequestURI(), string(sent)})
		mu.Unlock()
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write(body)
	}))
	t.Cleanup(server.Close)
	return server, func() []received { return requests }
}

func run(t *testing.T, op *operation.Operation, allowUnsafe bool) harnessx.Result {
	t.Helper()
	target := harnessx.Target{URL: op.URL.String(), Data: &scan.TargetOptions{AllowUnsafeMethods: allowUnsafe}}
	resource := harnessx.Resource{ID: op.ID, URL: op.URL.String(), Method: op.Method, Data: op}
	result, err := httpverboseerrors.Check.RunResource(t.Context(), target, resource, nil)
	require.NoError(t, err)
	return result
}

func TestVerboseErrors_FrameworkSamples(t *testing.T) {
	samples, err := filepath.Glob("testdata/*.txt")
	require.NoError(t, err)
	require.NotEmpty(t, samples)

	for _, sample := range samples {
		t.Run(filepath.Base(sample), func(t *testing.T) {
			body, err := os.ReadFile(sample)
			require.NoError(t, err)
			server, _ := serve(t, body)

			result := run(t, operation.MustNewOperation(http.MethodGet, server.URL+"/users/1", nil, nil), false)

			f, ok := harnessx.DataAs[*finding.Finding](result)
			require.True(t, ok)
			assert.NotEmpty(t, f.Extra["evidence"])
		})
	}
}

func TestVerboseErrors_GenericError(t *testing.T) {
	server, requests := serve(t, []byte(`{"error":"invalid request"}`))

	result := run(t, operation.MustNewOperation(http.MethodGet, server.URL+"/users/1?page=2", nil, nil), false)

	assert.Nil(t, result.Data)
	assert.False(t, result.Skipped)
	assert.Equal(t, []received{{http.MethodGet, "/users/vulnapi-invalid?page=2", ""}}, requests())
}

func TestVerboseErrors_RequestsPerOperationAreBounded(t *testing.T) {
	server, requests := serve(t, nil)
	op := operation.MustNewOperation(http.MethodPut, server.URL+"/api/users/42/roles", nil, nil)
	op.WithOpenapiOperation("/users/{userId}/roles", &openapi3.Operation{})

	run(t, op, true)

	assert.Equal(t, []received{
		{http.MethodPut, "/api/users/42/roles", `{"vulnapi":`},
		{http.MethodPut, "/api/users/vulnapi-invalid/roles", ""},
	}, requests())
	assert.Equal(t, "/api/users/42/roles", op.URL.Path, "the operation is not modified")
}

func TestVerboseErrors_QueryParameter(t *testing.T) {
	server, requests := serve(t, nil)

	run(t, operation.MustNewOperation(http.MethodGet, server.URL+"/users?page=2", nil, nil), false)

	assert.Equal(t, []received{{http.MethodGet, "/users?page=vulnapi-invalid", ""}}, requests())
}

func TestVerboseErrors_Skipped(t *testing.T) {
	server, requests := serve(t, nil)

	unsafe := run(t, operation.MustNewOperation(http.MethodPost, server.URL+"/users", nil, nil), false)
	nothingToMalform := run(t, operation.MustNewOperation(http.MethodGet, server.URL+"/users", nil, nil), false)

	assert.True(t, unsafe.Skipped)
	assert.True(t, nothingToMalform.Skipped)
	assert.Empty(t, requests())
}
