package request_test

import (
	"bytes"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/cerberauth/vulnapi/internal/request"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const loginResponse = `{"access_token":"issued-token-value","expires_in":3600}`

func TestDebugLogsNeverContainCredentials(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Set-Cookie", "session=cookie-secret-value")
		w.Header().Set("Location", "/next?apikey=query-secret-value")
		_, _ = w.Write([]byte(loginResponse))
	}))
	defer server.Close()

	var logs bytes.Buffer
	redactor := request.NewRedactor()
	redactor.AddName("X-Custom-Credential")
	redactor.AddName("sig")
	redactor.AddSecret("body-secret-value")
	client := request.NewClient(request.NewClientOptions{})
	client.SetLogger(slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug})), redactor)

	req, err := http.NewRequest(http.MethodPost, server.URL+"/?api_key=query-secret-value&sig=signature-value", strings.NewReader("password=form-secret-value&note=body-secret-value"))
	require.NoError(t, err)
	req.Header.Set("Authorization", "Bearer header-secret-value")
	req.Header.Set("X-Custom-Credential", "custom-secret-value")
	req.Header.Set("X-Unlisted", "unlisted-secret-value")
	req.Header.Set("Content-Type", "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.c2lnbmF0dXJl")
	req.AddCookie(&http.Cookie{Name: "session", Value: "cookie-secret-value"})

	res, err := client.Do(req)
	require.NoError(t, err)
	body, err := io.ReadAll(res.Body)
	require.NoError(t, err)
	require.NoError(t, res.Body.Close())

	assert.Equal(t, loginResponse, string(body), "logging keeps the body for the caller")
	assert.Contains(t, logs.String(), "msg=request")
	assert.Contains(t, logs.String(), "msg=response")
	assert.Contains(t, logs.String(), "[REDACTED]")
	for _, secret := range []string{"header-secret", "custom-secret", "unlisted-secret", "cookie-secret", "query-secret", "signature-value", "form-secret", "body-secret", "issued-token", "eyJhbGci"} {
		assert.NotContains(t, logs.String(), secret)
	}
}
