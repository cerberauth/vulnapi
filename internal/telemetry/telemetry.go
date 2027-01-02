// Package telemetry holds vulnapi's Argvio product metrics that are not tied to
// one package: the outcome of the HTTP requests a scan sends, and the class of
// the errors that stop a request or a check. Metric names, dimensions and the
// values they take are declared in the Argvio catalog. Every dimension value
// comes from a fixed list in this package, never from the target, the scanned
// spec or an error message.
package telemetry

import (
	"net/http"
	"time"

	"github.com/cerberauth/x/telemetryx/errclass"
	"github.com/getargvio/argvio-go"
)

var (
	requests        = argvio.NewCounter("http.requests", argvio.Dims("status"))
	requestErrors   = argvio.NewCounter("http.errors", argvio.Dims("reason"))
	requestDuration = argvio.NewDuration("http.request-duration")
)

// StatusLabel is the status dimension of http.requests: the codes a scan
// cares about on their own (authentication and rate limiting), the other codes
// by class, and "error" when no response came back.
func StatusLabel(resp *http.Response, err error) string {
	if err != nil || resp == nil {
		return "error"
	}
	switch code := resp.StatusCode; {
	case code == http.StatusUnauthorized:
		return "401"
	case code == http.StatusForbidden:
		return "403"
	case code == http.StatusTooManyRequests:
		return "429"
	case code >= 500:
		return "5xx"
	case code >= 400:
		return "4xx"
	case code >= 300:
		return "3xx"
	case code >= 200:
		return "2xx"
	default:
		return "1xx"
	}
}

type transport struct{ next http.RoundTripper }

// WrapTransport reports every request sent through next to Argvio (status,
// error class and duration) and returns its response and error unchanged. A
// nil next stands for http.DefaultTransport, looked up on each request.
func WrapTransport(next http.RoundTripper) http.RoundTripper {
	return &transport{next: next}
}

func (t *transport) RoundTrip(req *http.Request) (*http.Response, error) {
	next := t.next
	if next == nil {
		next = http.DefaultTransport
	}
	start := time.Now()
	resp, err := next.RoundTrip(req)
	ctx := req.Context()
	requestDuration.Record(ctx, time.Since(start))
	requests.Add(ctx, 1, StatusLabel(resp, err))
	if err != nil {
		requestErrors.Add(ctx, 1, errclass.Of(err))
	}
	return resp, err
}
