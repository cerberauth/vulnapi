package httpheaderscachecontrolauthenticated_test

import (
	"net/http"
	"testing"

	"github.com/cerberauth/harnessx"
	"github.com/cerberauth/vulnapi/internal/auth"
	"github.com/cerberauth/vulnapi/internal/finding"
	"github.com/cerberauth/vulnapi/internal/operation"
	httpheaderscachecontrolauthenticated "github.com/cerberauth/vulnapi/scan/misconfiguration/http_headers_cache_control_authenticated"
	httpheadersfetch "github.com/cerberauth/vulnapi/scan/misconfiguration/http_headers_fetch"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func run(t *testing.T, status int, header http.Header, authenticated bool) harnessx.Result {
	t.Helper()
	op := operation.MustNewOperation(http.MethodGet, "http://localhost:8080/", nil, nil)
	if authenticated {
		token := "token"
		op.SetSecuritySchemes([]*auth.SecurityScheme{auth.MustNewAuthorizationBearerSecurityScheme("default", &token)})
	}
	store := harnessx.NewStaticResultStore(harnessx.Result{
		CheckID: httpheadersfetch.Check.ID,
		Data: &httpheadersfetch.FetchResult{Attempt: &finding.Attempt{
			Response: &finding.Response{StatusCode: status, Header: header},
		}},
	})
	resource := harnessx.Resource{ID: "users", URL: op.URL.String(), Method: op.Method, Data: op}

	result, err := httpheaderscachecontrolauthenticated.Check.RunResource(t.Context(), harnessx.Target{URL: op.URL.String()}, resource, store)

	require.NoError(t, err)
	return result
}

func TestCacheControl(t *testing.T) {
	for _, tt := range []struct {
		name  string
		value []string
		found bool
	}{
		{"absent", nil, true},
		{"public", []string{"public, max-age=3600"}, true},
		{"max-age only", []string{"max-age=3600"}, true},
		{"no-store", []string{"no-store"}, false},
		{"private", []string{"private"}, false},
		{"no-cache", []string{"no-cache"}, false},
		{"one of several lines is public", []string{"no-store", "public"}, true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			header := http.Header{}
			if tt.value != nil {
				header["Cache-Control"] = tt.value
				header.Set("Vary", "Authorization")
			}

			result := run(t, http.StatusOK, header, true)

			f, ok := harnessx.DataAs[*finding.Finding](result)
			require.Equal(t, tt.found, ok)
			if ok && tt.value != nil {
				assert.Equal(t, "Authorization", f.Extra["vary"])
			}
		})
	}
}

func TestCacheControl_Skipped(t *testing.T) {
	assert.True(t, run(t, http.StatusOK, http.Header{}, false).Skipped, "no credentials")
	assert.True(t, run(t, http.StatusUnauthorized, http.Header{}, true).Skipped, "unsuccessful response")
}
