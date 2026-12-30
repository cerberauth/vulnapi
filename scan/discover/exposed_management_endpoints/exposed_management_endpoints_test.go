package exposedmanagementendpoints_test

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/cerberauth/harnessx"
	"github.com/cerberauth/vulnapi/internal/finding"
	"github.com/cerberauth/vulnapi/internal/operation"
	exposedmanagementendpoints "github.com/cerberauth/vulnapi/scan/discover/exposed_management_endpoints"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func run(t *testing.T, handler http.HandlerFunc) harnessx.Result {
	t.Helper()
	server := httptest.NewServer(handler)
	t.Cleanup(server.Close)

	op := operation.MustNewOperation(http.MethodGet, server.URL+"/api/", nil, nil)
	store := harnessx.NewStaticResultStore().WithResources(harnessx.Resource{ID: "api", Data: op})
	result, err := exposedmanagementendpoints.Check.Run(t.Context(), harnessx.Target{URL: op.URL.String()}, store)
	require.NoError(t, err)
	return result
}

func TestExposedManagementEndpoints(t *testing.T) {
	result := run(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/actuator":
			_, _ = w.Write([]byte(`{"_links":{"self":{"href":"/actuator"}}}`))
		case "/api/actuator/env":
			_, _ = w.Write([]byte(`{"propertySources":[]}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	})

	reported, ok := harnessx.DataAs[[]*finding.Finding](result)
	require.True(t, ok)
	byType := map[harnessx.FindingID]string{}
	for _, f := range reported {
		byType[f.FindingID] = f.Parameter
		assert.NotNil(t, f.Attempt)
	}
	assert.Contains(t, byType["exposed-management-endpoint"], "/api/actuator")
	assert.Contains(t, byType["exposed-management-interface"], "/api/actuator/env")
}

func TestExposedManagementEndpoints_CatchAll(t *testing.T) {
	result := run(t, func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"_links":{},"propertySources":[],"href":"/actuator"} Traefik haproxy`))
	})

	assert.Nil(t, result.Data)
}
