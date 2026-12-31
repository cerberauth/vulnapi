package operation

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/cerberauth/harnessx/probe"
	"github.com/cerberauth/vulnapi/internal/auth"
	"github.com/cerberauth/vulnapi/internal/request"
	"github.com/getkin/kin-openapi/openapi3"
	"golang.org/x/text/cases"
	"golang.org/x/text/language"
)

var operationIDInvalidChars = regexp.MustCompile(`[^a-zA-Z0-9]+`)

func GenerateOperationID(method string, path string) string {
	idSource := strings.ToLower(method)
	pathParts := strings.Split(path, "/")
	newPathParts := []string{}
	caser := cases.Title(language.English)
	for _, part := range pathParts {
		if part != "" {
			newPathParts = append(newPathParts, caser.String(part))
		}
	}
	if len(newPathParts) == 0 {
		return idSource + "Root"
	}

	idSource += strings.Join(newPathParts, "")
	return operationIDInvalidChars.ReplaceAllString(idSource, "")
}

type Operation struct {
	client *request.Client

	OpenAPIDocPath *string  `json:"-" yaml:"-"`
	Tags           []string `json:"-" yaml:"-"`
	ID             string   `json:"id" yaml:"id"`

	Method  string                 `json:"method" yaml:"method"`
	URL     url.URL                `json:"url" yaml:"url"`
	Body    []byte                 `json:"body,omitempty" yaml:"body,omitempty"`
	Cookies []*http.Cookie         `json:"cookies,omitempty" yaml:"cookies,omitempty"`
	Header  http.Header            `json:"header,omitempty" yaml:"header,omitempty"`
	Schemes []*auth.SecurityScheme `json:"securitySchemes" yaml:"securitySchemes"`

	// OptionalParameters are the parameters the contract declares that the
	// operation does not send, for checks probing them.
	OptionalParameters []Parameter `json:"-" yaml:"-"`
}

// Parameter is a query, header or cookie parameter with an example value.
type Parameter struct {
	In    string
	Name  string
	Value string
}

func getBody(body io.Reader) ([]byte, error) {
	if body == nil {
		return nil, nil
	}

	if bodyBuffer, ok := body.(*bytes.Buffer); ok {
		if bodyBuffer == nil {
			return nil, nil
		}
		return bodyBuffer.Bytes(), nil
	}

	return io.ReadAll(body)
}

func NewOperation(method string, operationUrl string, body io.Reader, client *request.Client) (*Operation, error) {
	operationClient := client
	if operationClient == nil {
		operationClient = request.NewClient(request.NewClientOptions{})
	}

	parsedUrl, err := url.Parse(operationUrl)
	if err != nil {
		return nil, err
	}

	bodyBuffer, err := getBody(body)
	if err != nil {
		return nil, err
	}

	return &Operation{
		client: operationClient,

		Method:  method,
		URL:     *parsedUrl,
		Body:    bodyBuffer,
		Cookies: []*http.Cookie{},
		Header:  http.Header{},
		Schemes: []*auth.SecurityScheme{auth.MustNewNoAuthSecurityScheme()},
	}, nil
}

func MustNewOperation(method string, operationUrl string, body *bytes.Buffer, client *request.Client) *Operation {
	operation, err := NewOperation(method, operationUrl, body, client)
	if err != nil {
		panic(err)
	}
	return operation
}

// ReachabilityTimeout bounds the request IsReachable sends.
const ReachabilityTimeout = 10 * time.Second

// IsReachable sends one HEAD request to the operation URL through the
// operation's client, so the proxy, TLS settings and timeouts in use for the
// scan apply. Any HTTP response, whatever its status, means reachable.
func (operation *Operation) IsReachable(ctx context.Context) error {
	switch operation.URL.Scheme {
	case "http", "https":
	default:
		return fmt.Errorf("unsupported scheme: %s", operation.URL.Scheme)
	}

	ctx, cancel := context.WithTimeout(ctx, ReachabilityTimeout)
	defer cancel()

	req, err := operation.newHTTPRequest(ctx, http.MethodHead, nil)
	if err != nil {
		return err
	}

	res, err := operation.HTTPClient().Do(req) //nolint:gosec // probing the scan target is the purpose
	if err != nil {
		return request.ExplainConnectionError(&operation.URL, err)
	}
	return res.Body.Close()
}

// NewOperationFromHTTPRequest builds an Operation from a plain *http.Request
// (e.g. one built via probe.NewRequest), reading its body into memory so
// the Operation can be replayed via NewHTTPRequest.
func NewOperationFromHTTPRequest(r *http.Request) (*Operation, error) {
	body, err := getBody(r.Body)
	if err != nil {
		return nil, err
	}

	return &Operation{
		client: request.NewClient(request.NewClientOptions{}),

		ID:      r.URL.String(),
		Method:  r.Method,
		URL:     *r.URL,
		Header:  r.Header,
		Cookies: r.Cookies(),
		Body:    body,

		Schemes: []*auth.SecurityScheme{auth.MustNewNoAuthSecurityScheme()},
	}, nil
}

func (operation *Operation) WithOpenapiOperation(docPath string, openapiOperation *openapi3.Operation) *Operation {
	if openapiOperation.OperationID != "" {
		operation.SetID(openapiOperation.OperationID)
	} else {
		operation.SetID(GenerateOperationID(operation.Method, docPath))
	}
	operation.OpenAPIDocPath = &docPath
	operation.Tags = slices.Clone(openapiOperation.Tags)

	return operation
}

func (operation *Operation) WithHeader(header http.Header) *Operation {
	operation.Header = header
	return operation
}

func (operation *Operation) WithCookies(cookies []*http.Cookie) *Operation {
	operation.Cookies = cookies
	return operation
}

// withHeaderValues sets every value of a header, replacing existing ones.
func withHeaderValues(name string, values []string) probe.RequestMutator {
	return func(req *http.Request) error {
		req.Header.Del(name)
		for _, v := range values {
			req.Header.Add(name, v)
		}
		return nil
	}
}

// NewHTTPRequest builds a plain *http.Request for this operation via
// probe.NewRequest. It applies, in order: the client's User-Agent, headers
// and cookies (e.g. -A, -H and -b flags), the operation's own headers and
// cookies, then any extra mutators (e.g. auth.RequestMutators for a security
// scheme). Later values override earlier ones.
func (operation *Operation) NewHTTPRequest(ctx context.Context, mutators ...probe.RequestMutator) (*http.Request, error) {
	return operation.newHTTPRequest(ctx, operation.Method, operation.Body, mutators...)
}

func (operation *Operation) newHTTPRequest(ctx context.Context, method string, body []byte, mutators ...probe.RequestMutator) (*http.Request, error) {
	client := operation.requestClient()

	all := make([]probe.RequestMutator, 0, 1+len(client.Header)+len(client.Cookies)+len(operation.Header)+len(operation.Cookies)+len(mutators))
	all = append(all, probe.WithHeader("User-Agent", client.GetUserAgent()))
	for _, header := range []http.Header{client.Header, operation.Header} {
		for k, v := range header {
			if len(v) == 0 {
				continue
			}
			all = append(all, withHeaderValues(k, v))
		}
	}
	for _, cookies := range [][]*http.Cookie{client.Cookies, operation.Cookies} {
		for _, c := range cookies {
			all = append(all, probe.WithCookie(c))
		}
	}
	all = append(all, mutators...)

	return probe.NewRequest(ctx, method, operation.URL.String(), bytes.NewReader(body), all...)
}

// requestClient returns the *request.Client this operation's requests are
// built from and sent through.
func (operation *Operation) requestClient() *request.Client {
	if operation.client == nil {
		return request.NewClient(request.NewClientOptions{})
	}
	return operation.client
}

// HTTPClient returns the *http.Client this operation's requests should be
// sent through.
func (operation *Operation) HTTPClient() *http.Client {
	return operation.requestClient().Client
}

// Transport returns the transport of the operation's client, nil for the
// default one.
func (operation *Operation) Transport() http.RoundTripper {
	return operation.HTTPClient().Transport
}

// Timeout returns the request timeout of the operation's client, 0 for none.
// The client's transport applies it.
func (operation *Operation) Timeout() time.Duration {
	return operation.requestClient().RequestTimeout()
}

// Concurrency returns how many requests to send at once under the limits of
// the operation's client.
func (operation *Operation) Concurrency() int {
	return operation.requestClient().Concurrency()
}

// UserAgent returns the User-Agent this operation's requests are sent with.
func (operation *Operation) UserAgent() string {
	client := operation.requestClient()
	if ua := client.Header.Get("User-Agent"); ua != "" {
		return ua
	}
	return client.GetUserAgent()
}

// ClientHeader returns a copy of the headers the client sends with every
// request, as opposed to Header, those of this operation.
func (operation *Operation) ClientHeader() http.Header {
	return operation.requestClient().Header.Clone()
}

// ClientCookies returns the cookies the client sends with every request, as
// opposed to Cookies, those of this operation.
func (operation *Operation) ClientCookies() []*http.Cookie {
	return slices.Clone(operation.requestClient().Cookies)
}

// WithClientOf sends the operation through the client of source.
func (operation *Operation) WithClientOf(source *Operation) *Operation {
	operation.client = source.client
	return operation
}

// WithoutClientCookie stops the client from sending the cookie name with this
// operation, leaving the client shared with other operations unchanged.
func (operation *Operation) WithoutClientCookie(name string) *Operation {
	if operation.client == nil {
		return operation
	}
	client := *operation.client
	client.Cookies = slices.DeleteFunc(slices.Clone(client.Cookies), func(c *http.Cookie) bool { return c.Name == name })
	operation.client = &client
	return operation
}

// SecuritySchemes returns the security schemes the operation declares,
// possibly none.
func (operation *Operation) SecuritySchemes() []*auth.SecurityScheme {
	return operation.Schemes
}

// PrimarySecurityScheme returns the first declared security scheme, or a
// no-auth one when there is none.
func (operation *Operation) PrimarySecurityScheme() *auth.SecurityScheme {
	if len(operation.Schemes) == 0 {
		return auth.MustNewNoAuthSecurityScheme()
	}
	return operation.Schemes[0]
}

// AcceptsUnauthenticated reports whether the operation declares no security
// scheme, or the no-auth one.
func (operation *Operation) AcceptsUnauthenticated() bool {
	if len(operation.Schemes) == 0 {
		return true
	}
	for _, securityScheme := range operation.Schemes {
		if securityScheme.GetType() == auth.None {
			return true
		}
	}
	return false
}

func (operation *Operation) SetSecuritySchemes(securitySchemes []*auth.SecurityScheme) *Operation {
	operation.Schemes = securitySchemes
	return operation
}

func (operation *Operation) GetPath() string {
	return operation.URL.Path
}

func (operation *Operation) GetOpenAPIDocPath() *string {
	return operation.OpenAPIDocPath
}

func (operation *Operation) SetID(id string) *Operation {
	operation.ID = id
	return operation
}

func (operation *Operation) GenerateID() *Operation {
	operation.SetID(GenerateOperationID(operation.Method, operation.URL.Path))
	return operation
}

func (operation *Operation) GetID() string {
	return operation.ID
}

// Clone returns a copy of the operation whose URL, body, header, cookies and
// security scheme list can be changed without affecting the original. The
// client and the security schemes themselves are shared, which is safe since
// schemes are not modified once built.
func (o *Operation) Clone() (*Operation, error) {
	u := o.URL
	if o.URL.User != nil {
		user := *o.URL.User
		u.User = &user
	}

	var cookies []*http.Cookie
	if o.Cookies != nil {
		cookies = make([]*http.Cookie, len(o.Cookies))
		for i, c := range o.Cookies {
			cookie := *c
			cookies[i] = &cookie
		}
	}

	var openAPIDocPath *string
	if o.OpenAPIDocPath != nil {
		docPath := *o.OpenAPIDocPath
		openAPIDocPath = &docPath
	}

	return &Operation{
		client: o.client,

		OpenAPIDocPath: openAPIDocPath,
		Tags:           slices.Clone(o.Tags),

		Method:  o.Method,
		URL:     u,
		Body:    bytes.Clone(o.Body),
		Cookies: cookies,
		Header:  o.Header.Clone(),
		Schemes: slices.Clone(o.Schemes),

		OptionalParameters: slices.Clone(o.OptionalParameters),

		ID: o.ID,
	}, nil
}
