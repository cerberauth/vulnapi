package scenario_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync"
	"testing"

	"github.com/cerberauth/harnessx"
	"github.com/cerberauth/vulnapi/internal/auth"
	"github.com/cerberauth/vulnapi/internal/request"
	"github.com/cerberauth/vulnapi/scan"
	"github.com/cerberauth/vulnapi/scenario"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestNewURLScan(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	defer server.Close()
	u, _ := url.Parse(server.URL)

	s, err := scenario.NewURLScan(context.Background(), harnessx.New(), http.MethodGet, u, "", nil, nil)

	require.NoError(t, err)
	assert.Equal(t, server.URL, s.Operations[0].URL.String())
	assert.Equal(t, http.MethodGet, s.Operations[0].Method)
	assert.Equal(t, []*auth.SecurityScheme{auth.MustNewNoAuthSecurityScheme()}, s.Operations[0].Schemes)
}

func TestNewURLScanWithUpperCaseAuthorizationHeader(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	defer server.Close()

	header := http.Header{}
	token := "token"
	header.Add("Authorization", "Bearer "+token)
	client := request.NewClient(request.NewClientOptions{
		Header: header,
	})
	u, _ := url.Parse(server.URL)

	s, err := scenario.NewURLScan(context.Background(), harnessx.New(), http.MethodGet, u, "", client, nil)

	require.NoError(t, err)
	assert.Equal(t, []*auth.SecurityScheme{auth.MustNewAuthorizationBearerSecurityScheme("default", &token)}, s.Operations[0].Schemes)
	// Should clear client header after setting security schemes
	assert.Empty(t, client.Header.Get("Authorization"))
}

func TestNewURLScanWithUpperCaseAuthorizationAndLowerCaseBearerHeader(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	defer server.Close()

	header := http.Header{}
	token := "token"
	header.Add("Authorization", "bearer "+token)
	client := request.NewClient(request.NewClientOptions{
		Header: header,
	})
	u, _ := url.Parse(server.URL)

	s, err := scenario.NewURLScan(context.Background(), harnessx.New(), http.MethodGet, u, "", client, nil)

	require.NoError(t, err)
	assert.Equal(t, []*auth.SecurityScheme{auth.MustNewAuthorizationBearerSecurityScheme("default", &token)}, s.Operations[0].Schemes)
}

func TestNewURLScanWithLowerCaseAuthorizationHeader(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	defer server.Close()

	header := http.Header{}
	token := "token"
	header.Add("authorization", "Bearer "+token)
	client := request.NewClient(request.NewClientOptions{
		Header: header,
	})
	u, _ := url.Parse(server.URL)

	s, err := scenario.NewURLScan(context.Background(), harnessx.New(), http.MethodGet, u, "", client, nil)

	require.NoError(t, err)
	assert.Equal(t, []*auth.SecurityScheme{auth.MustNewAuthorizationBearerSecurityScheme("default", &token)}, s.Operations[0].Schemes)
}

func TestNewURLScanWithAPIKeyInHeader(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	defer server.Close()

	apiKey := "token"
	tests := []struct {
		name string
	}{
		{
			name: "X-Api-Key",
		},
		{
			name: "Apikey",
		},
		{
			name: "App-Key",
		},
		{
			name: "X-Token",
		},
		{
			name: "Api-Secret",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			header := http.Header{}
			header.Add(tt.name, apiKey)
			client := request.NewClient(request.NewClientOptions{
				Header: header,
			})
			u, _ := url.Parse(server.URL)

			s, err := scenario.NewURLScan(context.Background(), harnessx.New(), http.MethodGet, u, "", client, nil)

			require.NoError(t, err)
			assert.Equal(t, []*auth.SecurityScheme{auth.MustNewAPIKeySecurityScheme(tt.name, auth.InHeader, &apiKey)}, s.Operations[0].Schemes)
			// Should clear client header after setting security schemes
			assert.Empty(t, client.Header.Get("Authorization"))
		})
	}
}

func TestNewURLScanWithHTTPBasic(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	defer server.Close()

	credentials := auth.NewHTTPBasicCredentials("admin", "password")
	header := http.Header{}
	header.Add("Authorization", "Basic YWRtaW46cGFzc3dvcmQ=")
	client := request.NewClient(request.NewClientOptions{
		Header: header,
	})
	u, _ := url.Parse(server.URL)

	s, err := scenario.NewURLScan(context.Background(), harnessx.New(), http.MethodGet, u, "", client, nil)

	require.NoError(t, err)
	assert.Equal(t, []*auth.SecurityScheme{auth.MustNewAuthorizationBasicSecurityScheme("default", credentials)}, s.Operations[0].Schemes)
	// Should clear client header after setting security schemes
	assert.Empty(t, client.Header.Get("Authorization"))
}

func TestNewURLScanWithHostPortURL(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	defer server.Close()
	serverURL, _ := url.Parse(server.URL)
	// url.Parse reads "localhost:port" as scheme "localhost"
	u, err := url.Parse("localhost:" + serverURL.Port())
	require.NoError(t, err)

	s, err := scenario.NewURLScan(context.Background(), harnessx.New(), http.MethodGet, u, "", nil, nil)

	require.NoError(t, err)
	assert.Equal(t, "http://localhost:"+serverURL.Port(), s.Operations[0].URL.String())
}

func TestNewURLScanWithMissingHost(t *testing.T) {
	_, err := scenario.NewURLScan(context.Background(), harnessx.New(), http.MethodGet, &url.URL{}, "", nil, nil)

	assert.Error(t, err)
}

func TestNewURLScanSendsClientHeadersAndCookies(t *testing.T) {
	var mu sync.Mutex
	var requests []*http.Request
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		requests = append(requests, r)
		mu.Unlock()
		w.WriteHeader(http.StatusNoContent)
	}))
	defer server.Close()

	header := http.Header{}
	header.Set("X-Tenant", "tenant")
	header.Set("User-Agent", "custom-agent")
	client := request.NewClient(request.NewClientOptions{
		Header:  header,
		Cookies: []*http.Cookie{{Name: "theme", Value: "dark"}},
	})
	u, _ := url.Parse(server.URL)
	s, err := scenario.NewURLScan(context.Background(), harnessx.New(), http.MethodGet, u, "", client, &scan.ScanOptions{
		IncludeScans: []string{"misconfiguration.http_headers"},
	})
	require.NoError(t, err)

	_, _, err = s.Execute(t.Context(), nil)

	require.NoError(t, err)
	mu.Lock()
	defer mu.Unlock()
	require.NotEmpty(t, requests)
	for _, r := range requests {
		assert.Equal(t, "tenant", r.Header.Get("X-Tenant"))
		assert.Equal(t, "custom-agent", r.Header.Get("User-Agent"))
		cookie, err := r.Cookie("theme")
		require.NoError(t, err)
		assert.Equal(t, "dark", cookie.Value)
	}
}
