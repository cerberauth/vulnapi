package request

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/time/rate"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) { return f(req) }

func respond(status int, header http.Header) *http.Response {
	if header == nil {
		header = http.Header{}
	}
	return &http.Response{StatusCode: status, Header: header, Body: io.NopCloser(strings.NewReader(""))}
}

// fakeTransport answers the statuses in order, then 200, and records the
// delays it is asked to sleep instead of sleeping.
func fakeTransport(header http.Header, statuses ...int) (*transport, *[]time.Duration, *[]string) {
	bodies, delays := []string{}, []time.Duration{}
	base := roundTripFunc(func(req *http.Request) (*http.Response, error) {
		body := ""
		if req.Body != nil {
			b, _ := io.ReadAll(req.Body)
			body = string(b)
		}
		bodies = append(bodies, body)
		if len(bodies) <= len(statuses) {
			return respond(statuses[len(bodies)-1], header), nil
		}
		return respond(http.StatusOK, nil), nil
	})
	t := newTransport(base, rate.NewLimiter(rate.Inf, 1), 0)
	t.sleep = func(_ context.Context, d time.Duration) error {
		delays = append(delays, d)
		return nil
	}
	return t, &delays, &bodies
}

func send(t *testing.T, rt http.RoundTripper, method, body string) *http.Response {
	t.Helper()
	req, err := http.NewRequest(method, "http://localhost/", strings.NewReader(body))
	require.NoError(t, err)
	res, err := rt.RoundTrip(req)
	require.NoError(t, err)
	require.NoError(t, res.Body.Close())
	return res
}

func TestTransportRetriesAfterRetryAfter(t *testing.T) {
	tr, delays, bodies := fakeTransport(http.Header{"Retry-After": {"1"}}, http.StatusTooManyRequests)

	res := send(t, tr, http.MethodPost, "payload")

	assert.Equal(t, http.StatusOK, res.StatusCode)
	assert.Equal(t, []time.Duration{time.Second}, *delays)
	assert.Equal(t, []string{"payload", "payload"}, *bodies)
	assert.Equal(t, int64(1), tr.retries.Load())
}

func TestTransportCapsRetryAfter(t *testing.T) {
	tr, delays, _ := fakeTransport(http.Header{"Retry-After": {"3600"}}, http.StatusTooManyRequests)

	send(t, tr, http.MethodGet, "")

	assert.Equal(t, []time.Duration{maxRetryDelay}, *delays)
}

func TestTransportReadsRetryAfterDate(t *testing.T) {
	now := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
	tr, delays, _ := fakeTransport(http.Header{"Retry-After": {now.Add(5 * time.Second).Format(http.TimeFormat)}}, http.StatusServiceUnavailable)
	tr.now = func() time.Time { return now }

	send(t, tr, http.MethodGet, "")

	assert.Equal(t, []time.Duration{5 * time.Second}, *delays)
}

func TestTransportBacksOffExponentiallyAndGivesUp(t *testing.T) {
	tr, delays, _ := fakeTransport(nil, 429, 429, 429, 429, 429)

	res := send(t, tr, http.MethodGet, "")

	assert.Equal(t, http.StatusTooManyRequests, res.StatusCode)
	require.Len(t, *delays, maxRetries)
	for attempt, delay := range *delays {
		assert.GreaterOrEqual(t, delay, retryBaseDelay<<attempt/2)
		assert.Less(t, delay, retryBaseDelay<<attempt)
	}
}

func TestTransportDoesNotRepeatUnsafeRequestsOnBare503(t *testing.T) {
	tr, delays, bodies := fakeTransport(nil, http.StatusServiceUnavailable)

	res := send(t, tr, http.MethodPost, "payload")

	assert.Equal(t, http.StatusServiceUnavailable, res.StatusCode)
	assert.Empty(t, *delays)
	assert.Len(t, *bodies, 1)
}

func TestTransportStopsWaitingWhenCancelled(t *testing.T) {
	tr, _, _ := fakeTransport(http.Header{"Retry-After": {"30"}}, http.StatusTooManyRequests)
	tr.sleep = sleep
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://localhost/", nil)
	require.NoError(t, err)
	start := time.Now()
	res, err := tr.RoundTrip(req) //nolint:bodyclose // no response is returned

	assert.Nil(t, res)
	assert.ErrorIs(t, err, context.DeadlineExceeded)
	assert.Less(t, time.Since(start), time.Second)
}

func TestTransportTimeoutExcludesTheLimiterWait(t *testing.T) {
	tr := newTransport(roundTripFunc(func(req *http.Request) (*http.Response, error) {
		if err := req.Context().Err(); err != nil {
			return nil, err
		}
		return respond(http.StatusOK, nil), nil
	}), rate.NewLimiter(rate.Every(50*time.Millisecond), 1), 10*time.Millisecond)

	send(t, tr, http.MethodGet, "")
	send(t, tr, http.MethodGet, "")
}

func TestClientsKeepTheirOwnRate(t *testing.T) {
	slow := NewClient(NewClientOptions{RateLimit: 1})
	fast := NewClient(NewClientOptions{RateLimit: 100})

	assert.Equal(t, rate.Limit(1), slow.transport.limiter.Limit())
	assert.Equal(t, rate.Limit(100), fast.transport.limiter.Limit())
	assert.Equal(t, 1, slow.Concurrency())
	assert.Equal(t, MaxConcurrency, fast.Concurrency())

	fast.SetMaxConcurrency(3)
	assert.Equal(t, 3, fast.Concurrency())
}

func TestAnyUserOfTheTransportIsLimited(t *testing.T) {
	var sent []time.Time
	server := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		sent = append(sent, time.Now())
	}))
	defer server.Close()
	// as jwtop probes and proxyaudit do, only the transport is reused
	client := &http.Client{Transport: NewClient(NewClientOptions{RateLimit: 20}).Transport}

	for range 4 {
		res, err := client.Get(server.URL)
		require.NoError(t, err)
		require.NoError(t, res.Body.Close())
	}

	require.Len(t, sent, 4)
	assert.GreaterOrEqual(t, sent[3].Sub(sent[0]), 140*time.Millisecond)
}
