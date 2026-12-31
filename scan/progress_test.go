package scan_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/cerberauth/harnessx"
	"github.com/cerberauth/reportx"
	"github.com/cerberauth/vulnapi/operation"
	"github.com/cerberauth/vulnapi/scan"
	httpheadersfetch "github.com/cerberauth/vulnapi/scan/misconfiguration/http_headers_fetch"
	hstsmaxage "github.com/cerberauth/vulnapi/scan/misconfiguration/http_headers_hsts_max_age_too_short"
	hstsmissing "github.com/cerberauth/vulnapi/scan/misconfiguration/http_headers_hsts_missing"
	proxyheaders "github.com/cerberauth/vulnapi/scan/misconfiguration/proxy_headers"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestProgressMatchesTheChecksWhichRun(t *testing.T) {
	server := httptest.NewServer(http.NotFoundHandler())
	defer server.Close()
	var operations operation.Operations
	for _, path := range []string{"/v1/a", "/v1/b", "/v1/c"} {
		op := operation.MustNewOperation(http.MethodGet, server.URL+path, nil, nil)
		op.GenerateID()
		operations = append(operations, op)
	}
	s, err := scan.NewScan(harnessx.New(), operations, &scan.ScanOptions{IncludeScans: []string{"misconfiguration.http_headers_hsts_missing"}})
	require.NoError(t, err)
	s.AddCheck(httpheadersfetch.Check)
	s.AddCheck(hstsmissing.Check)

	var progress []*scan.OperationScan
	report, errs, err := s.Execute(context.Background(), func(operationScan *scan.OperationScan) {
		progress = append(progress, operationScan)
	})

	require.NoError(t, err)
	require.Empty(t, errs)
	require.Len(t, progress, len(s.GetOperationsScans()))
	require.Len(t, progress, 3)
	for _, operationScan := range progress {
		assert.Equal(t, "misconfiguration.http_headers_hsts_missing", operationScan.CheckID)
		require.NotNil(t, operationScan.Operation)
	}
	assert.Equal(t, 3, report.Coverage.Run)
	assert.Equal(t, server.URL+"/v1", report.Target)
}

func TestErrorsOfPlumbingChecksAreReported(t *testing.T) {
	op := operation.MustNewOperation(http.MethodGet, "http://127.0.0.1:1/", nil, nil)
	s, err := scan.NewScan(harnessx.New(), operation.Operations{op}, nil)
	require.NoError(t, err)
	s.AddCheck(httpheadersfetch.Check)

	report, errs, err := s.Execute(context.Background(), nil)

	require.NoError(t, err)
	assert.NotEmpty(t, errs)
	require.Len(t, report.Errors, 1)
	assert.Equal(t, "misconfiguration.http_headers_fetch", report.Errors[0].CheckID)
	assert.Zero(t, report.Coverage.Errored)
	assert.Zero(t, report.Coverage.Run)
}

func TestObservationsOfPlumbingChecksAreNotReported(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Strict-Transport-Security", "max-age=63072000; includeSubDomains")
	}))
	defer server.Close()
	op := operation.MustNewOperation(http.MethodGet, server.URL, nil, nil)
	s, err := scan.NewScan(harnessx.New(), operation.Operations{op}, nil)
	require.NoError(t, err)
	for _, check := range proxyheaders.Checks() {
		s.AddCheck(check)
	}
	s.AddCheck(httpheadersfetch.Check).AddCheck(hstsmaxage.Check)

	report, errs, err := s.Execute(t.Context(), nil)

	require.NoError(t, err)
	require.Empty(t, errs)
	for _, f := range report.Findings {
		assert.NotEqual(t, reportx.StatusActive, f.Status, f.ID)
	}
	assert.Equal(t, 1, report.Coverage.Run)
}
