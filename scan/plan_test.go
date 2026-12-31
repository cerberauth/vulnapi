package scan_test

import (
	"context"
	"net/http"
	"testing"

	"github.com/cerberauth/harnessx"
	"github.com/cerberauth/vulnapi/internal/operation"
	"github.com/cerberauth/vulnapi/scan"
	httpheadersfetch "github.com/cerberauth/vulnapi/scan/misconfiguration/http_headers_fetch"
	hstsmissing "github.com/cerberauth/vulnapi/scan/misconfiguration/http_headers_hsts_missing"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestPlanListsTheChecksAndOperations(t *testing.T) {
	var operations operation.Operations
	for _, path := range []string{"/v1/a", "/v1/b"} {
		op := operation.MustNewOperation(http.MethodGet, "http://127.0.0.1:1"+path, nil, nil)
		op.GenerateID()
		operations = append(operations, op)
	}
	s, err := scan.NewScan(harnessx.New(), operations, &scan.ScanOptions{Operations: &scan.OperationFilter{Methods: []string{"get"}}})
	require.NoError(t, err)
	s.AddCheck(httpheadersfetch.Check)
	s.AddCheck(hstsmissing.Check)

	plan, err := s.Plan(context.Background())

	require.NoError(t, err)
	assert.Equal(t, "Scan (filtered: --method get)", s.Title)
	assert.Equal(t, "http://127.0.0.1:1/v1", plan.Target)
	assert.Len(t, plan.Operations, 2)
	require.Len(t, plan.Checks, 1)
	assert.Equal(t, "misconfiguration.http_headers_hsts_missing", plan.Checks[0].ID)
	assert.Equal(t, []string{"GET /v1/a", "GET /v1/b"}, plan.Checks[0].Operations)
	assert.Positive(t, plan.EstimatedRequests)
}

func TestOperationFilterUnmatched(t *testing.T) {
	op := operation.MustNewOperation(http.MethodGet, "http://localhost/users", nil, nil)
	op.Tags = []string{"users"}
	op.SetID("listUsers")
	filter := &scan.OperationFilter{
		Paths: []string{"/users", "/books"}, ExcludePaths: []string{"/admin"}, Tags: []string{"users", "admin"},
		OperationIDs: []string{"listUsers", "nope"}, Methods: []string{"GET", "PUT"},
	}

	assert.Equal(t, []string{"--include-path /books", "--exclude-path /admin", "--tag admin", "--operation-id nope", "--method PUT"}, filter.Unmatched(operation.Operations{op}))
	assert.Contains(t, filter.String(), "--exclude-path /admin --tag users")

	var none *scan.OperationFilter
	assert.Empty(t, none.Unmatched(nil))
	assert.Empty(t, none.String())

	_, err := scan.NewScan(harnessx.New(), operation.Operations{op}, &scan.ScanOptions{RequiredOperationMatches: &scan.OperationFilter{Tags: []string{"nope"}}})
	assert.ErrorContains(t, err, "no operation matches --tag nope")
}
