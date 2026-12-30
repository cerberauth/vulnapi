package callbackcheck_test

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/cerberauth/harnessx"
	"github.com/cerberauth/harnessx/callback"
	"github.com/cerberauth/reportx"
	"github.com/cerberauth/vulnapi/internal/auth"
	"github.com/cerberauth/vulnapi/internal/operation"
	"github.com/cerberauth/vulnapi/scan"
	"github.com/cerberauth/vulnapi/scenario"
	jwtlib "github.com/golang-jwt/jwt/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	jkuCheck = "jwt.jku_injection"
	x5uCheck = "jwt.x5u_injection"
)

// fetchKey returns the key served at keyURL, a JWKS or a certificate.
func fetchKey(keyURL string) (any, error) {
	resp, err := http.Get(keyURL) //nolint:gosec,noctx // the flaw under test
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}

	if block, _ := pem.Decode(body); block != nil {
		certificate, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, err
		}
		return certificate.PublicKey, nil
	}

	var set struct{ Keys []struct{ N, E string } }
	if err := json.Unmarshal(body, &set); err != nil || len(set.Keys) == 0 {
		return nil, io.ErrUnexpectedEOF
	}
	n, err := base64.RawURLEncoding.DecodeString(set.Keys[0].N)
	if err != nil {
		return nil, err
	}
	e, err := base64.RawURLEncoding.DecodeString(set.Keys[0].E)
	if err != nil {
		return nil, err
	}
	return &rsa.PublicKey{N: new(big.Int).SetBytes(n), E: int(new(big.Int).SetBytes(e).Int64())}, nil
}

// api accepts tokens signed with its key and, when it trusts header, with the
// key that header of the token points at.
func api(t *testing.T, key *rsa.PrivateKey, header string) string {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		tokenString := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		_, err := jwtlib.Parse(tokenString, func(token *jwtlib.Token) (any, error) {
			if keyURL, ok := token.Header[header].(string); ok {
				return fetchKey(keyURL)
			}
			return &key.PublicKey, nil
		}, jwtlib.WithValidMethods([]string{"RS256"}))
		if err != nil {
			w.WriteHeader(http.StatusUnauthorized)
		}
	}))
	t.Cleanup(server.Close)
	return server.URL
}

func newScan(t *testing.T, key *rsa.PrivateKey, collector callback.Collector, ids []string, urls ...string) *scan.Scan {
	t.Helper()
	token, err := jwtlib.NewWithClaims(jwtlib.SigningMethodRS256, jwtlib.MapClaims{"sub": "user", "exp": time.Now().Add(time.Hour).Unix()}).SignedString(key)
	require.NoError(t, err)

	var operations operation.Operations
	for i, u := range urls {
		op := operation.MustNewOperation(http.MethodGet, u, nil, nil)
		op.SetID(string(rune('a' + i)))
		op.SetSecuritySchemes([]*auth.SecurityScheme{auth.MustNewAuthorizationBearerSecurityScheme("default", &token)})
		operations = append(operations, op)
	}

	options := &scan.ScanOptions{IncludeScans: ids, Callback: collector, CallbackWait: 200 * time.Millisecond}
	s, err := scan.NewScan(harnessx.New(), operations, options)
	require.NoError(t, err)
	return scenario.WithAllCommonScans(s)
}

func active(report *reportx.Report) []reportx.Finding {
	var out []reportx.Finding
	for _, f := range report.Findings {
		if f.Status == reportx.StatusActive {
			out = append(out, f)
		}
	}
	return out
}

func listen(t *testing.T) callback.Collector {
	t.Helper()
	listener, err := callback.Listen(t.Context(), callback.ListenerOptions{Addr: "127.0.0.1:0"})
	require.NoError(t, err)
	t.Cleanup(func() { _ = listener.Close() })
	return listener
}

func TestCallbackInjections(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)

	for checkID, header := range map[string]string{jkuCheck: "jku", x5uCheck: "x5u"} {
		t.Run(header+" trusted", func(t *testing.T) {
			// two operations probed at once, each with its own callback URL
			s := newScan(t, key, listen(t), []string{checkID}, api(t, key, header)+"/a", api(t, key, header)+"/b")

			report, errs, err := s.Execute(context.Background(), nil)

			require.NoError(t, err)
			require.Empty(t, errs)
			found := active(report)
			require.Len(t, found, 2)
			var paths []string
			for _, f := range found {
				assert.Equal(t, checkID, f.ID)
				assert.Equal(t, header, f.Parameter)
				assert.Equal(t, "true", f.Extra["token_accepted"])
				assert.NotEmpty(t, f.Extra["callback_time"])
				assert.NotEmpty(t, f.Extra["callback_source"])
				u, err := url.Parse(strings.TrimPrefix(f.Extra["callback_request"], "GET "))
				require.NoError(t, err)
				paths = append(paths, u.Path)
			}
			assert.NotEqual(t, paths[0], paths[1])
		})

		t.Run(header+" ignored", func(t *testing.T) {
			s := newScan(t, key, listen(t), []string{checkID}, api(t, key, "none"))

			report, errs, err := s.Execute(context.Background(), nil)

			require.NoError(t, err)
			require.Empty(t, errs)
			assert.Empty(t, active(report))
		})
	}
}

func TestCallbackInjections_SkippedWithoutEndpoint(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	s := newScan(t, key, nil, []string{jkuCheck}, api(t, key, "jku"))

	report, errs, err := s.Execute(context.Background(), nil)

	require.NoError(t, err)
	require.Empty(t, errs)
	assert.Empty(t, active(report))
	assert.Positive(t, report.Coverage.Skipped)
}

func TestCallbackInjections_ExternalCollector(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)

	// a collector of the user records requests but serves no key
	requested := map[string]bool{}
	collector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/hits" {
			hits := []map[string]any{}
			if requested[r.URL.Query().Get("id")] {
				hits = append(hits, map[string]any{"time": time.Now(), "remote_addr": "192.0.2.1:1", "method": "GET", "path": "/k"})
			}
			_ = json.NewEncoder(w).Encode(hits)
			return
		}
		id, _, _ := strings.Cut(strings.TrimPrefix(r.URL.Path, "/"), "/")
		requested[id] = true
	}))
	defer collector.Close()

	s := newScan(t, key, callback.NewPoller(callback.PollerOptions{BaseURL: collector.URL}), []string{jkuCheck}, api(t, key, "jku"))

	report, errs, err := s.Execute(context.Background(), nil)

	require.NoError(t, err)
	require.Empty(t, errs)
	found := active(report)
	require.Len(t, found, 1)
	assert.Equal(t, "false", found[0].Extra["token_accepted"])
}
