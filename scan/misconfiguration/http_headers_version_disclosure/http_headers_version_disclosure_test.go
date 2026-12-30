package httpheadersversiondisclosure_test

import (
	"net/http"
	"testing"

	"github.com/cerberauth/harnessx"
	"github.com/cerberauth/vulnapi/internal/finding"
	"github.com/cerberauth/vulnapi/internal/operation"
	httpheadersfetch "github.com/cerberauth/vulnapi/scan/misconfiguration/http_headers_fetch"
	httpheadersversiondisclosure "github.com/cerberauth/vulnapi/scan/misconfiguration/http_headers_version_disclosure"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestVersionDisclosure(t *testing.T) {
	for _, tt := range []struct {
		name      string
		header    http.Header
		parameter string
	}{
		{"no banner", http.Header{}, ""},
		{"name only", http.Header{"Server": {"nginx"}}, ""},
		{"server version", http.Header{"Server": {"Apache-Coyote/9.0.30"}}, "Server"},
		{"both versions", http.Header{"Server": {"nginx/1.18.0"}, "X-Powered-By": {"PHP/7.4.3"}}, "Server, X-Powered-By"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			op := operation.MustNewOperation(http.MethodGet, "http://localhost:8080/", nil, nil)
			store := harnessx.NewStaticResultStore(harnessx.Result{
				CheckID: httpheadersfetch.Check.ID,
				Data: &httpheadersfetch.FetchResult{Attempt: &finding.Attempt{
					Response: &finding.Response{StatusCode: http.StatusOK, Header: tt.header},
				}},
			})
			resource := harnessx.Resource{ID: "users", URL: op.URL.String(), Method: op.Method, Data: op}

			result, err := httpheadersversiondisclosure.Check.RunResource(t.Context(), harnessx.Target{URL: op.URL.String()}, resource, store)

			require.NoError(t, err)
			f, ok := harnessx.DataAs[*finding.Finding](result)
			assert.Equal(t, tt.parameter != "", ok)
			if ok {
				assert.Equal(t, tt.parameter, f.Parameter)
			}
		})
	}
}
