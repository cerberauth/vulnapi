package server

import (
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync/atomic"
)

var (
	errTargetNotAllowed = errors.New("target is not allowed")
	errBudgetExceeded   = errors.New("the request budget of the scan is spent")
)

// allowed reports whether u is an HTTP URL of one of the targets.
func allowed(targets []string, u *url.URL) bool {
	if u.Scheme != "http" && u.Scheme != "https" {
		return false
	}
	host := strings.ToLower(u.Hostname())
	return slices.ContainsFunc(targets, func(target string) bool {
		target = strings.ToLower(target)
		if suffix, ok := strings.CutPrefix(target, "*"); ok {
			return strings.HasPrefix(suffix, ".") && strings.HasSuffix(host, suffix)
		}
		return host == target || strings.ToLower(u.Host) == target
	})
}

// guardedTransport is the only way out of a job: it refuses the requests to
// other hosts, redirections included, and the ones over budget.
type guardedTransport struct {
	next    http.RoundTripper
	targets []string
	budget  int64
	sent    atomic.Int64
}

func (t *guardedTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if !allowed(t.targets, req.URL) {
		return nil, fmt.Errorf("%w: %s", errTargetNotAllowed, req.URL.Host)
	}
	if t.sent.Add(1) > t.budget {
		return nil, errBudgetExceeded
	}
	return t.next.RoundTrip(req)
}
