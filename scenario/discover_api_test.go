package scenario_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"github.com/cerberauth/harnessx"
	"github.com/cerberauth/vulnapi/scenario"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestNewDiscoverScan(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	defer server.Close()
	u, _ := url.Parse(server.URL)

	s, err := scenario.NewDiscoverAPIScan(context.Background(), harnessx.New(), http.MethodGet, u, nil, nil)

	require.NoError(t, err)
	assert.Equal(t, server.URL, s.Operations[0].URL.String())
	assert.Equal(t, http.MethodGet, s.Operations[0].Method)
}

func TestNewDiscoverScanWithoutURLProto(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	defer server.Close()
	u, _ := url.Parse(server.URL)
	u.Scheme = ""

	s, err := scenario.NewDiscoverAPIScan(context.Background(), harnessx.New(), http.MethodGet, u, nil, nil)

	require.NoError(t, err)
	assert.Equal(t, "http", s.Operations[0].URL.Scheme)
	assert.Equal(t, http.MethodGet, s.Operations[0].Method)
}

func TestNewDiscoverScanWithHostPortURL(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	defer server.Close()
	serverURL, _ := url.Parse(server.URL)
	// url.Parse reads "localhost:port" as scheme "localhost"
	u, err := url.Parse("localhost:" + serverURL.Port())
	require.NoError(t, err)

	s, err := scenario.NewDiscoverAPIScan(context.Background(), harnessx.New(), http.MethodGet, u, nil, nil)

	require.NoError(t, err)
	assert.Equal(t, "http://localhost:"+serverURL.Port(), s.Operations[0].URL.String())
}

func TestNewDiscoverScanWhenNotReachable(t *testing.T) {
	u, _ := url.Parse("http://localhost:8009")

	_, err := scenario.NewDiscoverAPIScan(context.Background(), harnessx.New(), http.MethodGet, u, nil, nil)

	require.Error(t, err)
	assert.Contains(t, err.Error(), ":8009: connect: connection refused")
}

func TestNewDiscoverScanWithMissingHost(t *testing.T) {
	_, err := scenario.NewDiscoverAPIScan(context.Background(), harnessx.New(), http.MethodGet, &url.URL{}, nil, nil)

	assert.Error(t, err)
}
