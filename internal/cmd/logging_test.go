package cmd

import (
	"bytes"
	"log/slog"
	"net/http"
	"testing"

	"github.com/cerberauth/vulnapi/internal/auth"
	"github.com/cerberauth/vulnapi/internal/operation"
	"github.com/cerberauth/vulnapi/internal/request"
	"github.com/cerberauth/vulnapi/scan"
	"github.com/spf13/cobra"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func newLogCmd(t *testing.T, args ...string) *cobra.Command {
	t.Helper()
	c := &cobra.Command{}
	registerLogFlags(c)
	c.Flags().String("user", "", "")
	c.Flags().StringToString("security-schemes", nil, "")
	require.NoError(t, c.ParseFlags(args))
	return c
}

func TestNewLogger(t *testing.T) {
	for args, level := range map[string]slog.Level{"": slog.LevelWarn, "--verbose": slog.LevelInfo, "--debug": slog.LevelDebug} {
		c := newLogCmd(t)
		if args != "" {
			c = newLogCmd(t, args, "--log-format=json")
		}
		logger, err := newLogger(c)

		require.NoError(t, err)
		assert.True(t, logger.Enabled(t.Context(), level))
		assert.False(t, logger.Enabled(t.Context(), level-1))
	}

	_, err := newLogger(newLogCmd(t, "--log-format=xml"))
	assert.Error(t, err)
}

func TestRedactorKnowsTheSuppliedAndSentCredentials(t *testing.T) {
	redactor := newRedactor(newLogCmd(t, "--user=alice:user-password", "--security-schemes=key=scheme-value"))

	client := request.NewClient(request.NewClientOptions{})
	client.Header = http.Header{"Authorization": {"Bearer header-token"}, "X-Tenant": {"tenant-value"}, "Accept": {"text/plain"}}
	client.Cookies = []*http.Cookie{{Name: "session", Value: "cookie-value"}}
	op := operation.MustNewOperation(http.MethodGet, "http://localhost/", nil, client)
	queryKey, cookieKey := "query-value", "session-value"
	op.SetSecuritySchemes([]*auth.SecurityScheme{
		auth.MustNewAPIKeySecurityScheme("q", auth.InQuery, &queryKey),
		auth.MustNewAPIKeySecurityScheme("c", auth.InCookie, &cookieKey),
		auth.MustNewAuthorizationBasicSecurityScheme("basic", auth.NewHTTPBasicCredentials("bob", "basic-password")),
	})
	s, err := scan.NewScan(nil, nil, nil)
	require.Error(t, err)
	s = &scan.Scan{Operations: operation.Operations{op}}

	redactCredentials(redactor, client, []*scan.Scan{s})

	for _, secret := range []string{"user-password", "scheme-value", "header-token", "tenant-value", "cookie-value", "query-value", "session-value"} {
		assert.Equal(t, "[REDACTED]", redactor.String(secret), secret)
	}
	assert.Equal(t, "text/plain", redactor.String("text/plain"))
}

func TestPrintNotRun(t *testing.T) {
	redactor := request.NewRedactor()
	redactor.AddSecret("hidden-value")
	var out bytes.Buffer

	printNotRun(&out, redactor, nil)
	assert.Empty(t, out.String())

	printNotRun(&out, redactor, []scan.CheckOutcome{{CheckID: "a", Operation: "GET /", Reason: "no JWT"}, {CheckID: "b", Error: "boom hidden-value"}})
	assert.Contains(t, out.String(), "no JWT")
	assert.Contains(t, out.String(), "error: boom [REDACTED]")
}
