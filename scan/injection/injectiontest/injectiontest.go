// Package injectiontest runs an injection check against its handlers of
// test/stub.
package injectiontest

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/cerberauth/harnessx"
	"github.com/cerberauth/reportx"
	"github.com/cerberauth/vulnapi/internal/operation"
	"github.com/cerberauth/vulnapi/scan"
	"github.com/cerberauth/vulnapi/scenario"
	"github.com/cerberauth/vulnapi/test/stub"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Request is what the checks probe.
type Request struct {
	Method string
	Path   string
	Body   string
}

// Result is the outcome of a scan.
type Result struct {
	Finding  *reportx.Finding
	Coverage reportx.Coverage
	Requests int32
}

// Run scans handler with the check checkID and options.
func Run(t *testing.T, checkID string, handler http.HandlerFunc, request Request, options scan.ScanOptions) Result {
	t.Helper()
	var requests atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		handler(w, r)
	}))
	t.Cleanup(server.Close)

	method := request.Method
	if method == "" {
		method = http.MethodGet
	}
	op := operation.MustNewOperation(method, server.URL+request.Path, bytes.NewBufferString(request.Body), nil)
	op.GenerateID()

	options.IncludeScans = []string{checkID}
	s, err := scan.NewScan(harnessx.New(), operation.Operations{op}, &options)
	require.NoError(t, err)
	report, errs, err := scenario.WithAllCommonScans(s).Execute(t.Context(), nil)
	require.NoError(t, err)
	require.Empty(t, errs)

	result := Result{Coverage: report.Coverage, Requests: requests.Load()}
	for _, f := range report.Findings {
		if f.Status == reportx.StatusActive {
			result.Finding = &f
		}
	}
	return result
}

// Detects checks that checkID reports its vulnerable handler and not the safe
// one.
func Detects(t *testing.T, checkID string, request Request) {
	t.Helper()
	options := scan.ScanOptions{AllowIntrusive: true, AllowUnsafeMethods: true}

	vulnerable := Run(t, checkID, stub.Handlers(true)[checkID], request, options)
	require.NotNil(t, vulnerable.Finding)
	assert.Equal(t, checkID, vulnerable.Finding.ID)
	assert.NotEmpty(t, vulnerable.Finding.Extra["payload"])
	assert.NotNil(t, vulnerable.Finding.Evidence)

	safe := Run(t, checkID, stub.Handlers(false)[checkID], request, options)
	assert.Nil(t, safe.Finding)
	assert.Positive(t, safe.Requests)
}
