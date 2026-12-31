package request

import "net/http"

func BaseTransport(c *Client) http.RoundTripper { return c.transport.base }
