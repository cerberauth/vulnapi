package finding_test

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/cerberauth/harnessx"
	"github.com/cerberauth/reportx"
	"github.com/cerberauth/vulnapi/auth"
	"github.com/cerberauth/vulnapi/finding"
	"github.com/cerberauth/vulnapi/operation"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestAttemptConfirm(t *testing.T) {
	var bodies []string
	server := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		bodies = append(bodies, string(body))
	}))
	defer server.Close()
	op := operation.MustNewOperation(http.MethodPost, server.URL, bytes.NewBufferString("sent"), nil)
	attempt, err := finding.Fetch(context.Background(), op, nil)
	require.NoError(t, err)
	ok := func(again *finding.Attempt) bool { return again.Response.GetStatusCode() == http.StatusOK }

	confidence, confirmed := attempt.Confirm(context.Background(), "", true, ok)
	assert.True(t, confirmed)
	assert.Empty(t, confidence)
	_, confirmed = attempt.Confirm(context.Background(), "", true, func(*finding.Attempt) bool { return false })
	assert.False(t, confirmed)

	confidence, confirmed = attempt.Confirm(context.Background(), "", false, ok)
	assert.True(t, confirmed)
	assert.Equal(t, reportx.ConfidenceFirm, confidence)
	confidence, _ = (&finding.Attempt{}).Confirm(context.Background(), reportx.ConfidenceTentative, true, ok)
	assert.Equal(t, reportx.ConfidenceTentative, confidence)
	assert.Equal(t, []string{"sent", "sent", "sent"}, bodies)
}

func TestEvidenceHoldsTheDecisiveAndBaselineExchanges(t *testing.T) {
	attempt := func(url string) *finding.Attempt {
		req, err := http.NewRequest(http.MethodGet, url, strings.NewReader(""))
		require.NoError(t, err)
		req.Header.Set("Authorization", "Bearer token")
		return &finding.Attempt{Request: req}
	}

	ev := finding.Evidence(&finding.Finding{Attempt: attempt("https://example.com/a"), Baseline: attempt("https://example.com/b")}, nil)
	require.NotNil(t, ev)
	require.NotNil(t, ev.Baseline)
	assert.Equal(t, "https://example.com/b", ev.Baseline.RequestURL)
	assert.NotContains(t, ev.Baseline.RequestHeaders["Authorization"][0], "token")

	ev = finding.Evidence(&finding.Finding{
		Exchange:         &harnessx.Exchange{Method: http.MethodGet, URL: "https://example.com/c", RequestHeader: http.Header{"X-Key": {"secret"}}},
		BaselineExchange: &harnessx.Exchange{Method: http.MethodGet, URL: "https://example.com/d"},
	}, nil, "X-Key")
	require.NotNil(t, ev)
	assert.Equal(t, "https://example.com/c", ev.RequestURL)
	assert.Equal(t, "https://example.com/d", ev.Baseline.RequestURL)
	assert.NotEqual(t, "secret", ev.RequestHeaders["X-Key"][0])
	assert.Nil(t, finding.Evidence(&finding.Finding{}, nil))
}

func TestEvidenceMasksTheValuesOfTheSecurityScheme(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("key " + r.URL.Query().Get("k")))
	}))
	defer server.Close()
	value := "k3y-in-query"
	scheme, err := auth.NewAPIKeySecurityScheme("k", auth.InQuery, &value)
	require.NoError(t, err)
	op := operation.MustNewOperation(http.MethodGet, server.URL, nil, nil)
	attempt, err := finding.Fetch(context.Background(), op, scheme)
	require.NoError(t, err)

	for _, f := range []*finding.Finding{
		{Attempt: attempt, Baseline: attempt},
		{Exchange: harnessx.NewExchange(attempt.Request, http.StatusOK, nil, []byte(value))},
	} {
		ev := finding.Evidence(f, scheme.Secrets())
		require.NotNil(t, ev)
		assert.NotContains(t, ev.RequestURL+string(ev.ResponseBody), value)
		if f.Baseline != nil {
			assert.NotContains(t, ev.Baseline.RequestURL+string(ev.Baseline.ResponseBody), value)
		}
	}
	assert.Contains(t, attempt.Request.URL.String(), value)
}
