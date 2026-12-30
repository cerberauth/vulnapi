package proxycors_test

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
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

const prefix = "misconfiguration.http_headers_cors_"

// allow answers with the Access-Control-* headers of a CORS policy.
func allow(w http.ResponseWriter, origin string, credentials bool) {
	if origin == "" {
		return
	}
	w.Header().Set("Access-Control-Allow-Origin", origin)
	if credentials {
		w.Header().Set("Access-Control-Allow-Credentials", "true")
	}
}

// scanCORS runs the CORS checks against a server applying policy and returns
// the score of each check reporting an issue.
func scanCORS(t *testing.T, policy func(w http.ResponseWriter, origin, host string)) map[string]float64 {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		policy(w, r.Header.Get("Origin"), r.Host[:strings.LastIndex(r.Host, ":")])
	}))
	t.Cleanup(server.Close)

	op := operation.MustNewOperation(http.MethodGet, server.URL+"/account", nil, nil)
	s, err := scan.NewScan(harnessx.New(), operation.Operations{op}, &scan.ScanOptions{IncludeScans: []string{"misconfiguration.http_headers_cors"}})
	require.NoError(t, err)

	report, errs, err := scenario.WithAllCommonScans(s).Execute(t.Context(), nil)
	require.NoError(t, err)
	require.Empty(t, errs)

	found := map[string]float64{}
	for _, f := range report.Findings {
		if f.Status == reportx.StatusActive {
			found[strings.TrimPrefix(f.ID, prefix)] = f.CVSS40Score
		}
	}
	return found
}

func TestCORSChecks(t *testing.T) {
	for _, tt := range []struct {
		name   string
		policy func(w http.ResponseWriter, origin, host string)
		want   map[string]float64
	}{
		{"not configured", func(http.ResponseWriter, string, string) {}, map[string]float64{"missing": 0}},
		{"strict allow-list", func(w http.ResponseWriter, origin, _ string) {
			w.Header().Set("Vary", "Origin")
			if origin == "https://app.example.com" {
				allow(w, origin, true)
			}
		}, map[string]float64{}},
		{"wildcard", func(w http.ResponseWriter, _, _ string) {
			allow(w, "*", false)
		}, map[string]float64{"wildcard": 0}},
		{"wildcard with credentials", func(w http.ResponseWriter, _, _ string) {
			allow(w, "*", true)
		}, map[string]float64{"wildcard": 0, "wildcard_credentials": 7.1, "origin_reflection": 7.1}},
		{"reflection without credentials", func(w http.ResponseWriter, origin, _ string) {
			allow(w, origin, false)
		}, map[string]float64{"origin_reflection": 5.3, "null_origin": 7.1}},
		{"reflection with credentials", func(w http.ResponseWriter, origin, _ string) {
			allow(w, origin, true)
		}, map[string]float64{"origin_reflection": 7.1, "null_origin": 7.1}},
		{"null origin", func(w http.ResponseWriter, origin, _ string) {
			if origin == "null" {
				allow(w, origin, true)
			}
		}, map[string]float64{"null_origin": 7.1}},
		{"suffix match", func(w http.ResponseWriter, origin, host string) {
			if strings.HasSuffix(origin, host) {
				allow(w, origin, true)
			}
		}, map[string]float64{"weak_origin_matching": 7.1}},
		{"prefix match without credentials", func(w http.ResponseWriter, origin, host string) {
			if strings.HasPrefix(origin, "http://"+host) {
				allow(w, origin, false)
			}
		}, map[string]float64{"weak_origin_matching": 5.3}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, scanCORS(t, tt.policy))
		})
	}
}

func TestCORSChecks_ProbesCarryTheOperationCredentials(t *testing.T) {
	var mu sync.Mutex
	requests := map[string][]string{}
	server := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		requests[r.Method] = append(requests[r.Method], r.Header.Get("Authorization"))
	}))
	defer server.Close()

	op := operation.MustNewOperation(http.MethodPost, server.URL+"/account", nil, nil)
	token := "token"
	op.SetSecuritySchemes([]*auth.SecurityScheme{auth.MustNewAuthorizationBearerSecurityScheme("default", &token)})
	s, err := scan.NewScan(harnessx.New(), operation.Operations{op}, &scan.ScanOptions{IncludeScans: []string{prefix + "wildcard"}})
	require.NoError(t, err)

	_, _, err = scenario.WithAllCommonScans(s).Execute(t.Context(), nil)

	require.NoError(t, err)
	assert.Equal(t, []string{"Bearer token", "Bearer token", "Bearer token", "Bearer token"}, requests[http.MethodPost])
	assert.Equal(t, []string{""}, requests[http.MethodOptions], "a preflight carries no credentials")
}
