package httpdirectorylisting_test

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/cerberauth/harnessx"
	"github.com/cerberauth/vulnapi/internal/finding"
	"github.com/cerberauth/vulnapi/internal/operation"
	httpdirectorylisting "github.com/cerberauth/vulnapi/scan/misconfiguration/http_directory_listing"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const listing = "<html><head><title>Index of /api/uploads/</title></head><body><h1>Index of /api/uploads/</h1></body></html>"

func run(t *testing.T, handler http.HandlerFunc) harnessx.Result {
	t.Helper()
	server := httptest.NewServer(handler)
	t.Cleanup(server.Close)

	op := operation.MustNewOperation(http.MethodPost, server.URL+"/api/users", nil, nil)
	store := harnessx.NewStaticResultStore().WithResources(harnessx.Resource{ID: "users", Data: op})
	result, err := httpdirectorylisting.Check.Run(t.Context(), harnessx.Target{URL: op.URL.String()}, store)
	require.NoError(t, err)
	return result
}

func TestDirectoryListing_UnderParentOfTheOperation(t *testing.T) {
	result := run(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet && r.URL.Path == "/api/" {
			_, _ = w.Write([]byte(listing))
			return
		}
		w.WriteHeader(http.StatusNotFound)
	})

	f, ok := harnessx.DataAs[*finding.Finding](result)
	require.True(t, ok)
	assert.Equal(t, "/api/", f.Parameter)
}

func TestDirectoryListing_CatchAll(t *testing.T) {
	result := run(t, func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(listing))
	})

	assert.Nil(t, result.Data)
}
