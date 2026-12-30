package proxyheaders_test

import (
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/cerberauth/harnessx"
	"github.com/cerberauth/reportx"
	"github.com/cerberauth/vulnapi/internal/auth"
	"github.com/cerberauth/vulnapi/internal/operation"
	"github.com/cerberauth/vulnapi/scan"
	"github.com/cerberauth/vulnapi/scenario"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	cspUnsafeInline   = "misconfiguration.http_headers_csp_unsafe_inline"
	hstsMaxAge        = "misconfiguration.http_headers_hsts_max_age_too_short"
	permissionsPolicy = "misconfiguration.http_headers_permissions_policy_missing"
	referrerPolicy    = "misconfiguration.http_headers_referrer_policy"
	cacheControl      = "misconfiguration.http_headers_cache_control_authenticated"
)

// runCheck scans a server answering with header and returns the active
// finding of checkID, or nil, along with the requests the server received.
func runCheck(t *testing.T, checkID string, status int, header http.Header, authenticated bool) (*reportx.Finding, int32) {
	t.Helper()
	var requests atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		requests.Add(1)
		for name, values := range header {
			w.Header()[name] = values
		}
		w.WriteHeader(status)
	}))
	t.Cleanup(server.Close)

	op := operation.MustNewOperation(http.MethodGet, server.URL, nil, nil)
	if authenticated {
		token := "token"
		op.SetSecuritySchemes([]*auth.SecurityScheme{auth.MustNewAuthorizationBearerSecurityScheme("default", &token)})
	}
	s, err := scan.NewScan(harnessx.New(), operation.Operations{op}, &scan.ScanOptions{IncludeScans: []string{checkID}})
	require.NoError(t, err)

	report, errs, err := scenario.WithAllCommonScans(s).Execute(t.Context(), nil)
	require.NoError(t, err)
	require.Empty(t, errs)

	for _, f := range report.Findings {
		if f.ID == checkID && f.Status == reportx.StatusActive {
			return &f, requests.Load()
		}
	}
	return nil, requests.Load()
}

func TestHeaderChecks(t *testing.T) {
	html := "text/html; charset=utf-8"
	for _, tt := range []struct {
		name    string
		checkID string
		header  http.Header
		found   bool
		score   float64
	}{
		{"csp missing", cspUnsafeInline, http.Header{}, false, 0},
		{"csp strict", cspUnsafeInline, http.Header{"Content-Security-Policy": {"default-src 'none'"}}, false, 0},
		{"csp nonce", cspUnsafeInline, http.Header{"Content-Security-Policy": {"script-src 'unsafe-inline' 'nonce-abc'"}}, false, 0},
		{"csp unsafe-inline on HTML", cspUnsafeInline, http.Header{"Content-Type": {html}, "Content-Security-Policy": {"script-src 'self' 'unsafe-inline'"}}, true, 5.1},
		{"csp unsafe-inline on JSON", cspUnsafeInline, http.Header{"Content-Type": {"application/json"}, "Content-Security-Policy": {"default-src 'unsafe-inline'"}}, true, 0},
		{"csp multiple lines all unsafe", cspUnsafeInline, http.Header{"Content-Security-Policy": {"default-src 'unsafe-inline'", "script-src 'unsafe-inline'"}}, true, 0},
		{"csp multiple lines one strict", cspUnsafeInline, http.Header{"Content-Security-Policy": {"default-src 'unsafe-inline'", "default-src 'self'"}}, false, 0},

		{"hsts missing", hstsMaxAge, http.Header{}, false, 0},
		{"hsts long", hstsMaxAge, http.Header{"Strict-Transport-Security": {"max-age=63072000"}}, false, 0},
		{"hsts short", hstsMaxAge, http.Header{"Strict-Transport-Security": {"max-age=300"}}, true, 0},

		{"permissions policy set", permissionsPolicy, http.Header{"Permissions-Policy": {"camera=()"}}, false, 0},
		{"permissions policy missing", permissionsPolicy, http.Header{}, true, 0},

		{"referrer policy missing", referrerPolicy, http.Header{}, true, 0},
		{"referrer policy unsafe-url", referrerPolicy, http.Header{"Referrer-Policy": {"unsafe-url"}}, true, 0},
		{"referrer policy downgrade", referrerPolicy, http.Header{"Referrer-Policy": {"no-referrer-when-downgrade"}}, true, 0},
		{"referrer policy list ending unsafe", referrerPolicy, http.Header{"Referrer-Policy": {"no-referrer, unsafe-url"}}, true, 0},
		{"referrer policy multiple lines ending safe", referrerPolicy, http.Header{"Referrer-Policy": {"unsafe-url", "same-origin"}}, false, 0},
		{"referrer policy safe", referrerPolicy, http.Header{"Referrer-Policy": {"strict-origin-when-cross-origin"}}, false, 0},

		{"cache control absent", cacheControl, http.Header{}, true, 6.3},
		{"cache control public", cacheControl, http.Header{"Cache-Control": {"public, max-age=3600"}}, true, 6.3},
		{"cache control max-age only", cacheControl, http.Header{"Cache-Control": {"max-age=3600"}}, true, 6.3},
		{"cache control no-store", cacheControl, http.Header{"Cache-Control": {"no-store"}}, false, 0},
		{"cache control private", cacheControl, http.Header{"Cache-Control": {"private"}, "Vary": {"Authorization"}}, false, 0},
		{"cache control no-cache", cacheControl, http.Header{"Cache-Control": {"no-cache"}}, false, 0},
		{"cache control multiple lines", cacheControl, http.Header{"Cache-Control": {"no-store", "public"}}, true, 6.3},
	} {
		t.Run(tt.name, func(t *testing.T) {
			f, requests := runCheck(t, tt.checkID, http.StatusOK, tt.header, true)

			assert.Equal(t, int32(1), requests, "only the shared fetch is sent")
			if !tt.found {
				assert.Nil(t, f)
				return
			}
			require.NotNil(t, f)
			assert.InDelta(t, tt.score, f.CVSS40Score, 0.001)
		})
	}
}

func TestCacheControlCheck_Skipped(t *testing.T) {
	unauthenticated, _ := runCheck(t, cacheControl, http.StatusOK, http.Header{}, false)
	unsuccessful, _ := runCheck(t, cacheControl, http.StatusUnauthorized, http.Header{}, true)

	assert.Nil(t, unauthenticated)
	assert.Nil(t, unsuccessful)
}
