package scenario

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"github.com/cerberauth/vulnapi/internal/operation"
	"github.com/cerberauth/vulnapi/internal/request"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestEachHostIsProbedOnce(t *testing.T) {
	var probed []string
	server := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		probed = append(probed, r.URL.Path)
	}))
	defer server.Close()
	baseUrl, err := url.Parse(server.URL + "/v1")
	require.NoError(t, err)
	client := request.NewClient(request.NewClientOptions{})
	operations := operation.Operations{
		operation.MustNewOperation(http.MethodGet, server.URL+"/v1/a", nil, client),
		operation.MustNewOperation(http.MethodGet, server.URL+"/v1/b", nil, client),
	}

	require.NoError(t, checkHostsReachable(context.Background(), baseUrl, operations, client))
	assert.Equal(t, []string{"/v1"}, probed)

	operations = append(operations, operation.MustNewOperation(http.MethodGet, "http://127.0.0.1:1/a", nil, client))
	err = checkHostsReachable(context.Background(), baseUrl, operations, client)
	assert.ErrorContains(t, err, "http://127.0.0.1:1 is unreachable")
}
