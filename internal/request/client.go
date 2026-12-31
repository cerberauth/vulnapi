package request

import (
	"crypto/tls"
	"net/http"
	"net/url"
	"slices"
	"time"

	"github.com/cerberauth/vulnapi/internal/auth"
	"golang.org/x/time/rate"
)

// DefaultUserAgent is sent when neither the client nor the request sets a
// User-Agent.
const DefaultUserAgent = "vulnapi"

type Client struct {
	*http.Client
	transport *transport

	Header  http.Header
	Cookies []*http.Cookie

	// UserAgent is the default User-Agent, overridden by a User-Agent in
	// Header (e.g. from -A or -H). DefaultUserAgent is used when empty.
	UserAgent string

	Credentials *auth.CredentialRegistry
}

type NewClientOptions struct {
	Timeout            time.Duration
	RateLimit          int // requests per second, DefaultRate when 0
	MaxConcurrency     int // requests in flight per host, derived from the rate when 0
	ProxyURL           *url.URL
	InsecureSkipVerify bool

	Header  http.Header
	Cookies []*http.Cookie
}

// NewClientFromHTTPClient returns a client sending through a copy of
// httpClient at the rate of limiter, DefaultRate when nil. The timeout of
// httpClient applies to each request once the limiter lets it through.
func NewClientFromHTTPClient(httpClient *http.Client, limiter *rate.Limiter) *Client {
	limited := newTransport(httpClient.Transport, limiter, httpClient.Timeout)
	client := *httpClient
	client.Transport = limited
	client.Timeout = 0

	return &Client{
		Client:    &client,
		transport: limited,
		Header:    http.Header{},
		Cookies:   []*http.Cookie{},
	}
}

func NewClient(opts NewClientOptions) *Client {
	proxy := http.ProxyFromEnvironment
	if opts.ProxyURL != nil && opts.ProxyURL.String() != "" {
		proxy = http.ProxyURL(opts.ProxyURL)
	}

	base := &http.Transport{
		Proxy: proxy,

		MaxIdleConns:        100,
		MaxIdleConnsPerHost: 100,
	}
	if opts.InsecureSkipVerify {
		//nolint:gosec
		base.TLSClientConfig = &tls.Config{InsecureSkipVerify: true}
	}

	if opts.Timeout == 0 {
		opts.Timeout = 10 * time.Second
	}

	var limiter *rate.Limiter
	if opts.RateLimit > 0 {
		limiter = rate.NewLimiter(rate.Limit(opts.RateLimit), 1)
	}

	client := NewClientFromHTTPClient(&http.Client{Timeout: opts.Timeout, Transport: base}, limiter)
	client.SetMaxConcurrency(opts.MaxConcurrency)
	if opts.Header != nil {
		client.Header = opts.Header
	}
	if opts.Cookies != nil {
		client.Cookies = opts.Cookies
	}
	return client
}

// SetMaxConcurrency bounds the requests in flight per host, 0 to derive it
// from the rate.
func (c *Client) SetMaxConcurrency(n int) {
	c.transport.setConcurrency(n)
}

// Concurrency returns how many requests to send at once under the limits.
func (c *Client) Concurrency() int {
	return c.transport.Concurrency()
}

// RequestTimeout is the timeout of each request, 0 for none.
func (c *Client) RequestTimeout() time.Duration {
	return c.transport.timeout
}

// Retries counts the requests sent again because the target throttled them.
func (c *Client) Retries() int {
	return int(c.transport.retries.Load())
}

func (c *Client) WithUserAgent(userAgent string) *Client {
	c.UserAgent = userAgent
	return c
}

func (c *Client) GetUserAgent() string {
	if c.UserAgent == "" {
		return DefaultUserAgent
	}
	return c.UserAgent
}

func (c *Client) WithHeader(header http.Header) *Client {
	c.Header = header
	return c
}

func (c *Client) WithCookies(cookies []*http.Cookie) *Client {
	c.Cookies = cookies
	return c
}

func (c *Client) ClearSecurityScheme(securityScheme *auth.SecurityScheme) *Client {
	// delete security schemes headers and cookies when name and value are the same
	for k, v := range securityScheme.GetHeaders() {
		if len(v) > 0 && c.Header.Get(k) == v[0] {
			c.Header.Del(k)
		}
	}

	for _, sc := range securityScheme.GetCookies() {
		c.Cookies = slices.DeleteFunc(c.Cookies, func(cookie *http.Cookie) bool {
			return cookie.Name == sc.Name && cookie.Value == sc.Value
		})
	}
	return c
}

func (c *Client) ClearSecuritySchemes(securitySchemes []*auth.SecurityScheme) *Client {
	for _, securityScheme := range securitySchemes {
		c.ClearSecurityScheme(securityScheme)
	}
	return c
}
