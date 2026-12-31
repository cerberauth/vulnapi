package finding

import (
	"bytes"
	"context"
	"errors"
	"mime"
	"net/http"

	"github.com/cerberauth/harnessx"
	"github.com/cerberauth/reportx"

	"github.com/cerberauth/harnessx/probe"
	"github.com/cerberauth/vulnapi/auth"
	"github.com/cerberauth/vulnapi/operation"
	"github.com/google/uuid"
)

// Response is the HTTP response half of an Attempt.
type Response struct {
	StatusCode int
	Header     http.Header
	Body       *bytes.Buffer
}

func (r *Response) GetStatusCode() int { return r.StatusCode }

func (r *Response) GetHeader() http.Header { return r.Header }

func (r *Response) GetBody() *bytes.Buffer { return r.Body }

func (r *Response) GetCookies() []*http.Cookie {
	return (&http.Response{Header: r.Header}).Cookies()
}

// Attempt is the decisive request/response pair a check made against an
// operation, used both to decide pass/fail and as report evidence.
type Attempt struct {
	ID          string
	Request     *http.Request
	RequestBody []byte
	Response    *Response
	Err         error

	client  *http.Client
	secrets []string
}

// Fetch sends a request against op, applying securityScheme's headers/
// cookies (or op's own security scheme if securityScheme is nil), and
// returns the resulting Attempt. The returned Attempt is non-nil even when
// err is non-nil, mirroring the previous scan.ScanURL contract.
func Fetch(ctx context.Context, op *operation.Operation, securityScheme *auth.SecurityScheme) (*Attempt, error) {
	return fetch(ctx, op.HTTPClient(), op, securityScheme)
}

// FetchWithoutRedirect is Fetch returning a redirect response as is
// instead of following it.
func FetchWithoutRedirect(ctx context.Context, op *operation.Operation, securityScheme *auth.SecurityScheme) (*Attempt, error) {
	client := *op.HTTPClient()
	client.CheckRedirect = func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}
	return fetch(ctx, &client, op, securityScheme)
}

func fetch(ctx context.Context, client *http.Client, op *operation.Operation, securityScheme *auth.SecurityScheme) (*Attempt, error) {
	if securityScheme == nil {
		securityScheme = op.PrimarySecurityScheme()
	}

	req, err := op.NewHTTPRequest(ctx, auth.RequestMutators(securityScheme)...)
	if err != nil {
		return nil, err
	}

	attempt := &Attempt{
		ID:          op.GetID() + "-" + uuid.New().String(),
		Request:     req,
		RequestBody: op.Body,
		client:      client,
		secrets:     securityScheme.Secrets(),
	}

	resp, doErr := probe.DoResponse(ctx, client, req)
	if doErr != nil {
		attempt.Err = doErr
		return attempt, doErr
	}

	attempt.Response = &Response{
		StatusCode: resp.StatusCode,
		Header:     resp.Header,
		Body:       bytes.NewBuffer(resp.Body),
	}
	return attempt, nil
}

// Confirm sends the request of the attempt again and keeps a finding of
// confidence only when holds says the verdict still does, see harnessx.Confirm.
// A request with an unsafe method is only repeated when the scan allows them.
func (a *Attempt) Confirm(ctx context.Context, confidence reportx.Confidence, allowUnsafe bool, holds func(again *Attempt) bool) (reportx.Confidence, bool) {
	confirmed, ok := harnessx.Confirm(harnessx.Confidence(confidence), func() (int, bool, error) {
		again, err := a.repeat(ctx, allowUnsafe)
		if err != nil {
			return 0, false, err
		}
		return again.Response.GetStatusCode(), holds(again), nil
	})
	return reportx.Confidence(confirmed), ok
}

func (a *Attempt) repeat(ctx context.Context, allowUnsafe bool) (*Attempt, error) {
	if a.client == nil || a.Request == nil {
		return nil, errors.New("finding: the request cannot be repeated")
	}
	if !allowUnsafe && !isSafeMethod(a.Request.Method) {
		return nil, errors.New("finding: repeating " + a.Request.Method + " requests needs unsafe methods to be allowed")
	}
	req := a.Request.Clone(ctx)
	if a.Request.GetBody != nil {
		body, err := a.Request.GetBody()
		if err != nil {
			return nil, err
		}
		req.Body = body
	}
	resp, err := probe.DoResponse(ctx, a.client, req)
	if err != nil {
		return nil, err
	}
	return &Attempt{
		ID:          a.ID,
		Request:     req,
		RequestBody: a.RequestBody,
		client:      a.client,
		secrets:     a.secrets,
		Response:    &Response{StatusCode: resp.StatusCode, Header: resp.Header, Body: bytes.NewBuffer(resp.Body)},
	}, nil
}

func isSafeMethod(method string) bool {
	return method == http.MethodGet || method == http.MethodHead || method == http.MethodOptions
}

// IsUnauthorizedStatusCodeOrSimilar reports whether res's status code looks
// like an authorization/validation rejection rather than a success.
func IsUnauthorizedStatusCodeOrSimilar(res *Response) bool {
	return res.GetStatusCode() == http.StatusUnauthorized ||
		res.GetStatusCode() == http.StatusForbidden ||
		res.GetStatusCode() == http.StatusBadRequest ||
		res.GetStatusCode() == http.StatusNotFound ||
		res.GetStatusCode() == http.StatusInternalServerError
}

// IsRejected reports whether res, sent without valid credentials, was
// rejected, using baseline (the authenticated response, may be nil) to tell
// a catch-all or login page answer apart from the protected resource.
func IsRejected(res *Response, baseline *Response) bool {
	if res == nil {
		return true
	}
	if IsUnauthorizedStatusCodeOrSimilar(res) {
		return true
	}
	if isRedirect(res.StatusCode) {
		return baseline == nil || !isRedirect(baseline.StatusCode) ||
			res.Header.Get("Location") != baseline.Header.Get("Location")
	}
	if baseline == nil || !isSuccess(baseline.StatusCode) || !isSuccess(res.StatusCode) {
		return false
	}
	return mediaType(res.Header) != mediaType(baseline.Header)
}

func isRedirect(status int) bool {
	return status >= http.StatusMultipleChoices && status < http.StatusBadRequest && status != http.StatusNotModified
}

func isSuccess(status int) bool {
	return status >= http.StatusOK && status < http.StatusMultipleChoices
}

func mediaType(header http.Header) string {
	mt, _, err := mime.ParseMediaType(header.Get("Content-Type"))
	if err != nil {
		return ""
	}
	return mt
}
