package request

import (
	"context"
	"io"
	"log/slog"
	"math/rand/v2"
	"net/http"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/time/rate"
)

const (
	// DefaultRate is the number of requests per second sent when no rate is set.
	DefaultRate = 10

	// MaxConcurrency bounds the requests in flight to a host.
	MaxConcurrency = 20

	maxRetries     = 3
	maxRetryDelay  = 30 * time.Second
	retryBaseDelay = 500 * time.Millisecond
)

// transport limits the rate and the per-host concurrency of the requests of a
// Client, and retries the ones the target throttles.
type transport struct {
	base    http.RoundTripper
	limiter *rate.Limiter
	// timeout bounds each attempt, excluding the time waiting for the limiter.
	timeout time.Duration

	sleep func(ctx context.Context, d time.Duration) error
	now   func() time.Time

	retries atomic.Int64

	logger   *slog.Logger
	redactor *Redactor

	mu          sync.Mutex
	concurrency int
	hosts       map[string]chan struct{}
}

func newTransport(base http.RoundTripper, limiter *rate.Limiter, timeout time.Duration) *transport {
	if limiter == nil {
		limiter = rate.NewLimiter(DefaultRate, 1)
	}
	return &transport{
		base:    base,
		limiter: limiter,
		timeout: timeout,
		sleep:   sleep,
		now:     time.Now,
		hosts:   map[string]chan struct{}{},
	}
}

func sleep(ctx context.Context, d time.Duration) error {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

// Concurrency returns how many requests to send at once under the limits.
func (t *transport) Concurrency() int {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.concurrency > 0 {
		return t.concurrency
	}
	if limit := t.limiter.Limit(); limit < MaxConcurrency {
		return max(int(limit), 1)
	}
	return MaxConcurrency
}

func (t *transport) setConcurrency(n int) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.concurrency = n
	t.hosts = map[string]chan struct{}{}
}

// acquire takes one of the request slots of host and returns how to free it.
func (t *transport) acquire(ctx context.Context, host string) (func(), error) {
	size := t.Concurrency()
	t.mu.Lock()
	slots, ok := t.hosts[host]
	if !ok {
		slots = make(chan struct{}, size)
		t.hosts[host] = slots
	}
	t.mu.Unlock()

	select {
	case slots <- struct{}{}:
		return func() { <-slots }, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func (t *transport) RoundTrip(req *http.Request) (*http.Response, error) {
	for attempt := 0; ; attempt++ {
		resp, err := t.send(req)
		if err != nil || attempt >= maxRetries || !retryable(req, resp) {
			return resp, err
		}

		next := req.Clone(req.Context())
		if req.Body != nil && req.Body != http.NoBody {
			if req.GetBody == nil {
				return resp, nil
			}
			if next.Body, err = req.GetBody(); err != nil {
				return resp, nil
			}
		}

		delay := t.retryDelay(resp, attempt)
		if t.logger != nil {
			t.logger.InfoContext(req.Context(), "throttled, sending again", "method", req.Method, "url", t.redactor.URL(req.URL), "status", resp.StatusCode, "delay", delay)
		}
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<20))
		_ = resp.Body.Close()
		if err := t.sleep(req.Context(), delay); err != nil {
			return nil, err
		}
		t.retries.Add(1)
		req = next
	}
}

// send waits for the limiter and a slot, then sends req once.
func (t *transport) send(req *http.Request) (*http.Response, error) {
	release, err := t.acquire(req.Context(), req.URL.Host)
	if err != nil {
		return nil, err
	}
	// the slot is freed once the response headers are received, so a caller
	// keeping a body open while sending another request cannot deadlock
	defer release()

	if err := t.limiter.Wait(req.Context()); err != nil {
		return nil, err
	}

	cancel := context.CancelFunc(func() {})
	if t.timeout > 0 {
		var ctx context.Context
		ctx, cancel = context.WithTimeout(req.Context(), t.timeout)
		req = req.WithContext(ctx)
	}

	base := t.base
	if base == nil {
		base = http.DefaultTransport
	}
	resp, err := t.exchange(req, func() (*http.Response, error) { return base.RoundTrip(req) })
	if err != nil {
		cancel()
		return nil, err
	}
	resp.Body = &cancelOnClose{ReadCloser: resp.Body, cancel: cancel}
	return resp, nil
}

type cancelOnClose struct {
	io.ReadCloser
	cancel context.CancelFunc
}

func (b *cancelOnClose) Close() error {
	defer b.cancel()
	return b.ReadCloser.Close()
}

// retryable reports whether resp asks to send req again later. A 503 does not
// tell whether the request was processed, so without Retry-After it is only
// retried for methods which can safely be repeated.
func retryable(req *http.Request, resp *http.Response) bool {
	switch resp.StatusCode {
	case http.StatusTooManyRequests:
		return true
	case http.StatusServiceUnavailable:
		if resp.Header.Get("Retry-After") != "" {
			return true
		}
		switch req.Method {
		case "", http.MethodGet, http.MethodHead, http.MethodOptions, http.MethodTrace:
			return true
		}
	}
	return false
}

// retryDelay returns the delay Retry-After asks for, in seconds or as a date,
// or an exponential one with jitter, both capped at maxRetryDelay.
func (t *transport) retryDelay(resp *http.Response, attempt int) time.Duration {
	header := resp.Header.Get("Retry-After")
	if seconds, err := strconv.Atoi(header); err == nil && seconds >= 0 {
		return time.Duration(min(seconds, int(maxRetryDelay/time.Second))) * time.Second
	}
	if date, err := http.ParseTime(header); err == nil {
		return min(max(date.Sub(t.now()), 0), maxRetryDelay)
	}
	backoff := min(retryBaseDelay<<attempt, maxRetryDelay)
	return backoff/2 + rand.N(backoff/2) //nolint:gosec // jitter, not a secret
}
