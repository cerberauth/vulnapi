package proxypack_test

import (
	"io"
	"net/http"
	"testing"

	"github.com/cerberauth/harnessx"
	"github.com/cerberauth/proxyaudit/proxy/scanctx"
	"github.com/cerberauth/vulnapi/internal/auth"
	"github.com/cerberauth/vulnapi/internal/operation"
	"github.com/cerberauth/vulnapi/scan/internal/proxypack"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestScanContext(t *testing.T) {
	op := operation.MustNewOperation(http.MethodPost, "http://localhost:8080/users", nil, nil)
	op.Body = []byte("body")
	token := "token"
	op.SetSecuritySchemes([]*auth.SecurityScheme{auth.MustNewAuthorizationBearerSecurityScheme("default", &token)})

	data, err := proxypack.ScanContext(t.Context(), harnessx.Target{}, &harnessx.Resource{Data: op})
	require.NoError(t, err)
	sctx, ok := data.(*scanctx.ScanContext)
	require.True(t, ok)

	probe, err := sctx.Request(t.Context(), http.MethodGet, "http://localhost:8080/other", nil)
	require.NoError(t, err)
	body, err := io.ReadAll(probe.Body)
	require.NoError(t, err)

	assert.Equal(t, http.MethodPost, probe.Method, "a GET probe stands for the operation")
	assert.Equal(t, "/other", probe.URL.Path)
	assert.Equal(t, "body", string(body))
	assert.Equal(t, "Bearer token", probe.Header.Get("Authorization"))

	preflight, err := sctx.Request(t.Context(), http.MethodOptions, "http://localhost:8080/users", nil)
	require.NoError(t, err)

	assert.Equal(t, http.MethodOptions, preflight.Method)
	assert.Empty(t, preflight.Header.Get("Authorization"))
	assert.Equal(t, "/users", op.URL.Path, "the operation is not modified")
}

func TestScanContext_Invalid(t *testing.T) {
	_, noResource := proxypack.ScanContext(t.Context(), harnessx.Target{}, nil)
	_, noOperation := proxypack.ScanContext(t.Context(), harnessx.Target{}, &harnessx.Resource{})

	assert.Error(t, noResource)
	assert.Error(t, noOperation)
}
