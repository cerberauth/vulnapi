package server_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cerberauth/vulnapi/server"
	"github.com/getkin/kin-openapi/openapi3"
	"github.com/getkin/kin-openapi/openapi3filter"
	"github.com/getkin/kin-openapi/routers"
	"github.com/getkin/kin-openapi/routers/legacy"
	jwtlib "github.com/golang-jwt/jwt/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const token = "server-test-token"

func config() server.Config {
	return server.Config{
		AllowedTargets: []string{"127.0.0.1"},
		Token:          token,
		Workers:        2,
		QueueSize:      4,
		Budget:         500,
		Rate:           1000,
		JobTimeout:     time.Minute,
		TTL:            time.Minute,
		Version:        "test",
	}
}

// api calls a server, checking every exchange against openapi.yaml.
type api struct {
	t      *testing.T
	url    string
	token  string
	router routers.Router
}

func start(t *testing.T, config server.Config) *api {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	s, err := server.New(ctx, config)
	require.NoError(t, err)
	done := make(chan struct{})
	go func() {
		defer close(done)
		s.Run(ctx)
	}()
	httpServer := httptest.NewServer(s.Handler())
	t.Cleanup(func() {
		httpServer.Close()
		cancel()
		<-done
	})

	doc, err := openapi3.NewLoader().LoadFromFile("openapi.yaml")
	require.NoError(t, err)
	require.NoError(t, doc.Validate(ctx))
	doc.Servers = openapi3.Servers{{URL: httpServer.URL}}
	router, err := legacy.NewRouter(doc)
	require.NoError(t, err)
	return &api{t: t, url: httpServer.URL, token: config.Token, router: router}
}

func (a *api) do(method string, path string, body string) (int, []byte) {
	a.t.Helper()
	req, err := http.NewRequest(method, a.url+path, strings.NewReader(body))
	require.NoError(a.t, err)
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	if a.token != "" {
		req.Header.Set("Authorization", "Bearer "+a.token)
	}
	res, err := http.DefaultClient.Do(req)
	require.NoError(a.t, err)
	content, err := io.ReadAll(res.Body)
	require.NoError(a.t, err)
	require.NoError(a.t, res.Body.Close())

	route, params, err := a.router.FindRoute(req)
	require.NoError(a.t, err)
	input := &openapi3filter.ResponseValidationInput{
		RequestValidationInput: &openapi3filter.RequestValidationInput{Request: req, PathParams: params, Route: route},
		Status:                 res.StatusCode,
		Header:                 res.Header,
		Options:                &openapi3filter.Options{IncludeResponseStatus: true},
	}
	// reports are checked by their own tests
	if !strings.Contains(path, "/report") || res.StatusCode != http.StatusOK {
		input.SetBodyBytes(content)
		assert.NoError(a.t, openapi3filter.ValidateResponse(context.Background(), input), "%s %s: %s", method, path, content)
	}
	return res.StatusCode, content
}

type scanView struct {
	ID       string         `json:"id"`
	Status   server.Status  `json:"status"`
	Coverage map[string]int `json:"coverage"`
	Error    string         `json:"error"`
}

func (a *api) submit(request server.Request) scanView {
	a.t.Helper()
	body, err := json.Marshal(request)
	require.NoError(a.t, err)
	status, content := a.do(http.MethodPost, "/scans", string(body))
	require.Equal(a.t, http.StatusAccepted, status, string(content))
	var view scanView
	require.NoError(a.t, json.Unmarshal(content, &view))
	return view
}

func (a *api) get(id string) scanView {
	a.t.Helper()
	status, content := a.do(http.MethodGet, "/scans/"+id, "")
	require.Equal(a.t, http.StatusOK, status, string(content))
	var view scanView
	require.NoError(a.t, json.Unmarshal(content, &view))
	return view
}

func (a *api) wait(id string) scanView {
	a.t.Helper()
	var view scanView
	require.Eventually(a.t, func() bool {
		view = a.get(id)
		return view.Status != server.StatusQueued && view.Status != server.StatusRunning
	}, 30*time.Second, 50*time.Millisecond)
	return view
}

// target records the Authorization headers it receives.
type target struct {
	url  string
	mu   sync.Mutex
	seen []string
}

func newTarget(t *testing.T, handler func(w http.ResponseWriter, r *http.Request)) *target {
	t.Helper()
	recorded := &target{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		recorded.mu.Lock()
		recorded.seen = append(recorded.seen, r.Header.Get("Authorization"))
		recorded.mu.Unlock()
		if handler != nil {
			handler(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	recorded.url = srv.URL
	return recorded
}

func (t *target) requests() []string {
	t.mu.Lock()
	defer t.mu.Unlock()
	return append([]string(nil), t.seen...)
}

func TestScanLifecycle(t *testing.T) {
	scanned := newTarget(t, nil)
	settings := config()
	settings.Credentials = map[string]string{"ci": "ci-token"}
	a := start(t, settings)

	submitted := a.submit(server.Request{Type: "curl", Target: scanned.url, Credential: "ci", Scans: []string{"misconfiguration"}})
	finished := a.wait(submitted.ID)

	require.Equal(t, server.StatusCompleted, finished.Status, finished.Error)
	assert.Positive(t, finished.Coverage["run"])
	assert.Contains(t, scanned.requests(), "Bearer ci-token")

	status, report := a.do(http.MethodGet, "/scans/"+submitted.ID+"/report", "")
	require.Equal(t, http.StatusOK, status)
	assert.Contains(t, string(report), "misconfiguration.http_headers_csp_missing")
	assert.NotContains(t, string(report), "ci-token")

	status, report = a.do(http.MethodGet, "/scans/"+submitted.ID+"/report?format=sarif", "")
	require.Equal(t, http.StatusOK, status)
	assert.Contains(t, string(report), `"2.1.0"`)

	status, _ = a.do(http.MethodGet, "/scans/"+submitted.ID+"/report?format=pdf", "")
	assert.Equal(t, http.StatusBadRequest, status)
	status, _ = a.do(http.MethodGet, "/scans/unknown", "")
	assert.Equal(t, http.StatusNotFound, status)
}

func TestOpenAPIScanOnlyReachesAllowedTargets(t *testing.T) {
	other := newTarget(t, nil)
	// the same machine under a name which is not allowed
	otherURL := strings.Replace(other.url, "127.0.0.1", "localhost", 1)
	scanned := newTarget(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			http.Redirect(w, r, otherURL, http.StatusFound)
		}
	})
	settings := config()
	// with a credential, the OpenID Connect configuration is looked up
	settings.Credentials = map[string]string{"ci": "ci-token"}
	a := start(t, settings)

	finished := a.wait(a.submit(server.Request{Type: "openapi", Target: scanned.url, Credential: "ci", Document: `openapi: "3.0.3"
info: {title: test, version: "1"}
servers: [{url: "http://example.com"}]
components:
  securitySchemes:
    oidc: {type: openIdConnect, openIdConnectUrl: "` + otherURL + `/.well-known/openid-configuration"}
security: [{oidc: []}]
paths:
  /users:
    get:
      responses:
        "200": {description: ok}
`}).ID)

	require.Equal(t, server.StatusCompleted, finished.Status, finished.Error)
	assert.NotEmpty(t, scanned.requests())
	assert.Empty(t, other.requests())
}

func TestRequestsAreRefused(t *testing.T) {
	a := start(t, config())

	for body, expected := range map[string]int{
		`{"type": "curl", "target": "http://example.com"}`:                         http.StatusForbidden,
		`{"type": "curl", "target": "file:///etc/passwd"}`:                         http.StatusBadRequest,
		`{"type": "curl", "target": "http://user:pass@127.0.0.1"}`:                 http.StatusBadRequest,
		`{"type": "curl", "target": "http://127.0.0.1", "credential": "unknown"}`:  http.StatusBadRequest,
		`{"type": "curl", "target": "http://127.0.0.1", "rate": "fast"}`:           http.StatusBadRequest,
		`{"type": "curl", "target": "http://127.0.0.1", "budget": -1}`:             http.StatusBadRequest,
		`{"type": "openapi", "target": "http://127.0.0.1"}`:                        http.StatusBadRequest,
		`{"type": "curl", "target": "http://127.0.0.1", "document": "openapi: 3"}`: http.StatusBadRequest,
		`{"type": "ftp", "target": "http://127.0.0.1"}`:                            http.StatusBadRequest,
		`{"type": "curl", "target": "http://127.0.0.1", "allow_intrusive": true}`:  http.StatusBadRequest,
	} {
		status, content := a.do(http.MethodPost, "/scans", body)
		assert.Equal(t, expected, status, "%s: %s", body, content)
	}

	res, err := http.Post(a.url+"/scans", "text/plain", bytes.NewBufferString("{}"))
	require.NoError(t, err)
	require.NoError(t, res.Body.Close())
	assert.Equal(t, http.StatusUnauthorized, res.StatusCode)

	a.token = "wrong"
	status, _ := a.do(http.MethodGet, "/scans/unknown", "")
	assert.Equal(t, http.StatusUnauthorized, status)
}

func TestCancelAndQueueLimit(t *testing.T) {
	release := make(chan struct{})
	var once sync.Once
	scanned := newTarget(t, func(_ http.ResponseWriter, r *http.Request) {
		select {
		case <-release:
		case <-r.Context().Done():
		}
	})
	settings := config()
	settings.Workers, settings.QueueSize = 1, 1
	a := start(t, settings)
	t.Cleanup(func() { once.Do(func() { close(release) }) })
	request := server.Request{Type: "curl", Target: scanned.url}

	running := a.submit(request)
	require.Eventually(t, func() bool { return a.get(running.ID).Status == server.StatusRunning }, 5*time.Second, 10*time.Millisecond)
	queued := a.submit(request)
	body, err := json.Marshal(request)
	require.NoError(t, err)
	status, _ := a.do(http.MethodPost, "/scans", string(body))
	assert.Equal(t, http.StatusTooManyRequests, status)
	status, _ = a.do(http.MethodGet, "/scans/"+queued.ID+"/report", "")
	assert.Equal(t, http.StatusConflict, status)

	for _, id := range []string{queued.ID, running.ID} {
		status, _ = a.do(http.MethodDelete, "/scans/"+id, "")
		assert.Equal(t, http.StatusNoContent, status)
		assert.Equal(t, server.StatusCancelled, a.get(id).Status)
	}
}

func TestJobsDoNotShareTheirLimits(t *testing.T) {
	var fast, slow atomic.Int32
	fastTarget := newTarget(t, func(http.ResponseWriter, *http.Request) { fast.Add(1) })
	slowTarget := newTarget(t, func(http.ResponseWriter, *http.Request) { slow.Add(1) })
	a := start(t, config())

	slowJob := a.submit(server.Request{Type: "curl", Target: slowTarget.url, Rate: "2/s"})
	fastJob := a.submit(server.Request{Type: "curl", Target: fastTarget.url, Budget: 20})
	finished := a.wait(fastJob.ID)

	require.Equal(t, server.StatusCompleted, finished.Status, finished.Error)
	assert.LessOrEqual(t, fast.Load(), int32(20), "the budget of the job bounds its requests")
	assert.Less(t, slow.Load(), int32(10), "the slow job keeps its rate")
	status, _ := a.do(http.MethodDelete, "/scans/"+slowJob.ID, "")
	assert.Equal(t, http.StatusNoContent, status)
}

func TestJWTAuthentication(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	encode := func(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }
	var issuer string
	provider := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/.well-known/openid-configuration" {
			_ = json.NewEncoder(w).Encode(map[string]string{"jwks_uri": issuer + "/keys"})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"keys": []map[string]string{{
			"kty": "RSA", "kid": "1", "alg": "RS256", "use": "sig",
			"n": encode(key.N.Bytes()), "e": encode(big.NewInt(int64(key.E)).Bytes()),
		}}})
	}))
	defer provider.Close()
	issuer = provider.URL
	sign := func(subject string, audience string) string {
		jwt := jwtlib.NewWithClaims(jwtlib.SigningMethodRS256, jwtlib.MapClaims{"iss": issuer, "aud": audience, "sub": subject, "exp": time.Now().Add(time.Hour).Unix()})
		jwt.Header["kid"] = "1"
		signed, err := jwt.SignedString(key)
		require.NoError(t, err)
		return signed
	}
	settings := config()
	settings.Token, settings.JWT = "", &server.JWTConfig{Issuer: issuer, Audience: "vulnapi"}
	a := start(t, settings)

	a.token = sign("alice", "vulnapi")
	job := a.submit(server.Request{Type: "curl", Target: newTarget(t, nil).url, Scans: []string{"misconfiguration.http_headers_csp_missing"}})
	a.wait(job.ID)

	a.token = sign("bob", "vulnapi")
	status, _ := a.do(http.MethodGet, "/scans/"+job.ID, "")
	assert.Equal(t, http.StatusNotFound, status, "jobs belong to their sender")

	a.token = sign("alice", "another")
	status, _ = a.do(http.MethodGet, "/scans/"+job.ID, "")
	assert.Equal(t, http.StatusUnauthorized, status)
}

func TestNewRefusesUnsafeConfigurations(t *testing.T) {
	for name, change := range map[string]func(*server.Config){
		"no allowed target": func(c *server.Config) { c.AllowedTargets = nil },
		"no worker":         func(c *server.Config) { c.Workers = 0 },
		"two auth methods":  func(c *server.Config) { c.JWT = &server.JWTConfig{Issuer: "i", Audience: "a"} },
		"JWT without audience": func(c *server.Config) {
			c.Token, c.JWT = "", &server.JWTConfig{Issuer: "http://127.0.0.1"}
		},
	} {
		settings := config()
		change(&settings)
		_, err := server.New(context.Background(), settings)
		assert.Error(t, err, name)
	}
}

func TestServeNeedsAuthenticationBeyondLoopback(t *testing.T) {
	settings := config()
	settings.Token = ""
	s, err := server.New(context.Background(), settings)
	require.NoError(t, err)

	listener, err := net.Listen("tcp", "0.0.0.0:0")
	require.NoError(t, err)
	assert.ErrorContains(t, s.Serve(context.Background(), listener), "authentication is required")

	listener, err = net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	assert.NoError(t, s.Serve(ctx, listener))

	for address, loopback := range map[string]bool{"127.0.0.1:80": true, "localhost": true, "[::1]:80": true, "0.0.0.0:80": false, ":8080": false, "example.com:80": false} {
		assert.Equal(t, loopback, server.IsLoopback(address), address)
	}
}

func TestReportsNeverContainCredentials(t *testing.T) {
	echo := newTarget(t, func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, r.URL.RawQuery+r.Header.Get("Authorization"))
	})
	settings := config()
	settings.Credentials = map[string]string{"ci": "very+secret/value"}
	a := start(t, settings)

	finished := a.wait(a.submit(server.Request{Type: "openapi", Target: echo.url, Credential: "ci", Document: `openapi: "3.0.3"
info: {title: test, version: "1"}
components:
  securitySchemes:
    key: {type: apiKey, in: query, name: k}
security: [{key: []}]
paths:
  /:
    get:
      responses:
        "200": {description: ok}
`}).ID)
	require.Equal(t, server.StatusCompleted, finished.Status, finished.Error)

	for _, format := range []string{"json", "yaml", "sarif", "html", "markdown", "terminal"} {
		status, report := a.do(http.MethodGet, "/scans/"+finished.ID+"/report?format="+format, "")
		require.Equal(t, http.StatusOK, status)
		for _, secret := range []string{"very+secret", "very%2Bsecret", "secret/value", "secret%2Fvalue"} {
			assert.NotContains(t, string(report), secret, format)
		}
	}
}
