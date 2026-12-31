package request

import (
	"bytes"
	"io"
	"log/slog"
	"net/http"
	"time"
)

// maxLoggedBody bounds how much of a body is logged.
const maxLoggedBody = 2048

// SetLogger logs the throttling of the client's requests at info level, and
// each request and response, with credentials redacted, at debug level. Call
// it before sending requests.
func (c *Client) SetLogger(logger *slog.Logger, redactor *Redactor) {
	c.transport.logger = logger
	c.transport.redactor = redactor
}

// exchange logs req and its outcome when the logger is at debug level.
func (t *transport) exchange(req *http.Request, send func() (*http.Response, error)) (*http.Response, error) {
	if t.logger == nil || !t.logger.Enabled(req.Context(), slog.LevelDebug) {
		return send()
	}

	var requestBody []byte
	if req.GetBody != nil {
		if body, err := req.GetBody(); err == nil {
			requestBody, _ = io.ReadAll(io.LimitReader(body, maxLoggedBody))
			_ = body.Close()
		}
	}
	t.logger.DebugContext(req.Context(), "request",
		"method", req.Method, "url", t.redactor.URL(req.URL), "headers", t.redactor.Headers(req.Header),
		"body_size", max(req.ContentLength, 0), "body", t.redactor.String(string(requestBody)))

	start := time.Now()
	res, err := send()
	if err != nil {
		t.logger.DebugContext(req.Context(), "request failed", "method", req.Method, "url", t.redactor.URL(req.URL), "error", t.redactor.String(err.Error()))
		return nil, err
	}

	// the logged part of the body is read ahead and given back to the caller
	head, _ := io.ReadAll(io.LimitReader(res.Body, maxLoggedBody))
	res.Body = struct {
		io.Reader
		io.Closer
	}{io.MultiReader(bytes.NewReader(head), res.Body), res.Body}
	t.logger.DebugContext(req.Context(), "response",
		"method", req.Method, "url", t.redactor.URL(req.URL), "status", res.StatusCode, "duration", time.Since(start),
		"headers", t.redactor.Headers(res.Header), "body_size", res.ContentLength, "body", t.redactor.String(string(head)))
	return res, nil
}
