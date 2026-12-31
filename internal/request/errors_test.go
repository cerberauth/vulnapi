package request_test

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/cerberauth/vulnapi/internal/request"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func reach(t *testing.T, target string) error {
	t.Helper()
	parsed, err := url.Parse(target)
	require.NoError(t, err)
	client := &http.Client{Transport: &http.Transport{}}
	res, err := client.Get(target)
	if err == nil {
		return res.Body.Close()
	}
	return request.ExplainConnectionError(parsed, err)
}

func TestConnectionFailuresAreExplained(t *testing.T) {
	untrusted := httptest.NewTLSServer(http.NotFoundHandler())
	defer untrusted.Close()
	plain := httptest.NewServer(http.NotFoundHandler())
	defer plain.Close()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	closed := "http://" + listener.Addr().String()
	require.NoError(t, listener.Close())

	for name, tt := range map[string]struct{ target, want string }{
		"untrusted certificate":        {untrusted.URL, "not signed by a trusted authority (use -k/--insecure"},
		"certificate for another name": {strings.Replace(untrusted.URL, "127.0.0.1", "localhost", 1), "(use -k/--insecure to scan anyway)"},
		"plain HTTP":                   {strings.Replace(plain.URL, "http://", "https://", 1), "use http:// instead of https://"},
		"closed port":                  {closed, "connection refused"},
	} {
		t.Run(name, func(t *testing.T) {
			err := reach(t, tt.target)

			require.ErrorContains(t, err, tt.want)
			assert.NotContains(t, err.Error(), "\n")
			assert.Error(t, errors.Unwrap(err))
		})
	}
}

func TestSlowServerIsExplained(t *testing.T) {
	release := make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { <-release }))
	defer server.Close()
	defer close(release)
	target, err := url.Parse(server.URL)
	require.NoError(t, err)
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()

	_, cause := (&net.Dialer{}).DialContext(ctx, "tcp", "192.0.2.1:81")

	assert.ErrorContains(t, request.ExplainConnectionError(target, cause), "did not answer in time")
	assert.Equal(t, assert.AnError, request.ExplainConnectionError(target, assert.AnError))
}
