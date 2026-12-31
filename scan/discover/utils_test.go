package discover_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"github.com/cerberauth/vulnapi/internal/auth"
	"github.com/cerberauth/vulnapi/internal/operation"
	"github.com/cerberauth/vulnapi/internal/request"
	"github.com/cerberauth/vulnapi/scan/discover"
	"github.com/getkin/kin-openapi/openapi3"
	"github.com/jarcoal/httpmock"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestExtractBaseURL(t *testing.T) {
	testCases := []struct {
		inputURL  string
		expected  string
		expectErr bool
	}{
		{
			inputURL: "https://example.com/path/to/resource",
			expected: "https://example.com",
		},
		{
			inputURL: "http://localhost:1234",
			expected: "http://localhost:1234",
		},
	}

	for _, tc := range testCases {
		input, err := url.Parse(tc.inputURL)
		if err != nil {
			t.Fatalf("failed to parse input URL: %v", err)
		}

		baseURL := discover.ExtractBaseURL(input)

		assert.Equal(t, tc.expected, baseURL.String())
	}
}

func TestScanSecList_Failed_WhenUnknownSeclist(t *testing.T) {
	securityScheme := auth.MustNewNoAuthSecurityScheme()
	op := operation.MustNewOperation(http.MethodGet, "http://localhost:1234", nil, nil)

	_, err := discover.ScanSecList(context.Background(), "test", "unknown.txt", op, securityScheme)

	assert.ErrorContains(t, err, `unknown sec list "unknown.txt"`)
}

func TestScanURLs_Passed_WhenNotFoundURLs(t *testing.T) {
	client := request.NewClient(request.NewClientOptions{})
	httpmock.ActivateNonDefault(client.Client)
	t.Cleanup(httpmock.DeactivateAndReset)

	securityScheme := auth.MustNewNoAuthSecurityScheme()
	op := operation.MustNewOperation(http.MethodGet, "http://localhost:1234", nil, client)
	op.SetSecuritySchemes([]*auth.SecurityScheme{securityScheme})

	httpmock.RegisterResponder(op.Method, op.URL.String(), httpmock.NewBytesResponder(http.StatusNoContent, nil))
	httpmock.RegisterResponder(http.MethodGet, "http://localhost:1234/path1", httpmock.NewStringResponder(http.StatusNotFound, "Not Found"))
	httpmock.RegisterResponder(http.MethodGet, "http://localhost:1234/path2", httpmock.NewStringResponder(http.StatusNotFound, "Not Found"))

	f, err := discover.ScanURLs(context.Background(), []string{"path1", "path2"}, op, securityScheme)

	require.NoError(t, err)
	assert.Equal(t, 2, httpmock.GetTotalCallCount())
	assert.Nil(t, f)
}

func TestScanURLs_Failed_WhenFoundExposedURLs(t *testing.T) {
	client := request.NewClient(request.NewClientOptions{})
	httpmock.ActivateNonDefault(client.Client)
	t.Cleanup(httpmock.DeactivateAndReset)

	securityScheme := auth.MustNewNoAuthSecurityScheme()
	op := operation.MustNewOperation(http.MethodGet, "http://localhost:1234", nil, client)
	op.SetSecuritySchemes([]*auth.SecurityScheme{securityScheme})

	httpmock.RegisterResponder(op.Method, op.URL.String(), httpmock.NewBytesResponder(http.StatusNoContent, nil))
	httpmock.RegisterResponder(http.MethodGet, "http://localhost:1234/path1", httpmock.NewStringResponder(http.StatusNotFound, "Not Found"))
	httpmock.RegisterResponder(http.MethodGet, "http://localhost:1234/path2", httpmock.NewStringResponder(http.StatusOK, "OK"))

	httpmock.RegisterNoResponder(httpmock.NewStringResponder(http.StatusNotFound, "Not Found"))

	f, err := discover.ScanURLs(context.Background(), []string{"path1", "path2"}, op, securityScheme)

	require.NoError(t, err)
	// both paths, the missing one and the evidence of the exposed one
	assert.Equal(t, 4, httpmock.GetTotalCallCount())
	require.NotNil(t, f)
	assert.Equal(t, "http://localhost:1234/path2", f.Parameter)
}

func TestScanURLs_DoesNotHangWhenSomeRequestsFail(t *testing.T) {
	client := request.NewClient(request.NewClientOptions{})
	httpmock.ActivateNonDefault(client.Client)
	t.Cleanup(httpmock.DeactivateAndReset)

	securityScheme := auth.MustNewNoAuthSecurityScheme()
	op := operation.MustNewOperation(http.MethodGet, "http://localhost:1234", nil, client)
	httpmock.RegisterResponder(http.MethodGet, "http://localhost:1234/exposed", httpmock.NewStringResponder(http.StatusOK, "secret"))
	httpmock.RegisterResponder(http.MethodGet, "http://localhost:1234/also-exposed", httpmock.NewStringResponder(http.StatusOK, "secret"))
	httpmock.RegisterResponder(http.MethodGet, "http://localhost:1234/failing", httpmock.NewErrorResponder(errors.New("connection reset")))
	httpmock.RegisterNoResponder(httpmock.NewStringResponder(http.StatusNotFound, "Not Found"))

	// the first request of the chunk fails, which used to drop the rest of
	// the chunk and hang the collector
	scanUrls := []string{"/failing", "/exposed", "/missing", "/also-exposed"}
	f, err := discover.ScanURLs(context.Background(), scanUrls, op, securityScheme)

	require.NoError(t, err)
	require.NotNil(t, f)
	assert.Equal(t, "http://localhost:1234/exposed", f.Parameter)
	assert.Equal(t, "http://localhost:1234/exposed, http://localhost:1234/also-exposed", f.Extra["discovered_urls"])
}

func TestScanURLs_ReturnsErrorWhenEveryRequestFails(t *testing.T) {
	client := request.NewClient(request.NewClientOptions{})
	httpmock.ActivateNonDefault(client.Client)
	t.Cleanup(httpmock.DeactivateAndReset)

	securityScheme := auth.MustNewNoAuthSecurityScheme()
	op := operation.MustNewOperation(http.MethodGet, "http://localhost:1234", nil, client)
	httpmock.RegisterNoResponder(httpmock.NewErrorResponder(errors.New("connection refused")))

	f, err := discover.ScanURLs(context.Background(), []string{"/a", "/b"}, op, securityScheme)

	assert.Nil(t, f)
	assert.ErrorContains(t, err, "connection refused")
}

func TestScanURLs_SoftNotFound(t *testing.T) {
	for _, tt := range []struct{ name, contentType, body string }{
		{"single-page app", "text/html", "<!doctype html><html><body>swagger openapi graphql</body></html>"},
		{"JSON answer", "application/json", `{"message":"not found"}`},
		{"text answer", "text/plain", "nothing here"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", tt.contentType)
				_, _ = w.Write([]byte(tt.body))
			}))
			defer server.Close()
			op := operation.MustNewOperation(http.MethodGet, server.URL, nil, request.NewClient(request.NewClientOptions{RateLimit: 500}))

			for _, list := range []string{"swagger.txt", "graphql.txt", "healthcheck.txt", "well-known.txt"} {
				f, err := discover.ScanSecList(t.Context(), "test", list, op, auth.MustNewNoAuthSecurityScheme())

				require.NoError(t, err)
				assert.Nil(t, f, list)
			}
			f, err := discover.ScanURLs(t.Context(), []string{".env", "config.json", "backup.zip", ".aws/", "index.html"}, op, auth.MustNewNoAuthSecurityScheme())

			require.NoError(t, err)
			assert.Nil(t, f)
		})
	}
}

func TestScanURLs_UnderTheBasePath(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/v1/.env" {
			_, _ = w.Write([]byte("SECRET_KEY=value"))
			return
		}
		_, _ = w.Write([]byte("<!doctype html><html></html>"))
	}))
	defer server.Close()
	client := request.NewClient(request.NewClientOptions{RateLimit: 500})

	contract := operation.MustNewOperation(http.MethodGet, server.URL+"/api/v1/users/1", nil, client)
	contract.WithOpenapiOperation("/users/{id}", &openapi3.Operation{})
	for _, op := range []*operation.Operation{
		operation.MustNewOperation(http.MethodGet, server.URL+"/api/v1/", nil, client),
		contract,
	} {
		f, err := discover.ScanURLs(t.Context(), []string{".env"}, op, auth.MustNewNoAuthSecurityScheme())

		require.NoError(t, err)
		require.NotNil(t, f)
		assert.Equal(t, server.URL+"/api/v1/.env", f.Parameter)
		assert.NotNil(t, f.Attempt)
	}
}
