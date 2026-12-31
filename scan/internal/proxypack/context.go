package proxypack

import (
	"context"
	"errors"
	"net/http"
	"net/url"

	"github.com/cerberauth/harnessx"
	"github.com/cerberauth/proxyaudit/proxy/scanctx"
	"github.com/cerberauth/vulnapi/internal/auth"
	"github.com/cerberauth/vulnapi/internal/checkutil"
	"github.com/cerberauth/vulnapi/internal/operation"
	"github.com/cerberauth/vulnapi/internal/request"
)

// ScanContext is the embed context of the proxyaudit checks sending requests:
// their probes carry the operation's method, body, headers and credentials and
// go through its client.
func ScanContext(_ context.Context, _ harnessx.Target, resource *harnessx.Resource) (any, error) {
	if resource == nil {
		return nil, errors.New("proxypack: no resource")
	}
	op, ok := checkutil.Operation(*resource)
	if !ok {
		return nil, errors.New("proxypack: resource missing *operation.Operation")
	}
	return &scanctx.ScanContext{HTTPClient: op.HTTPClient(), NewRequest: requestFactory(op)}, nil
}

func requestFactory(op *operation.Operation) scanctx.RequestFactory {
	return func(ctx context.Context, method, target string) (*http.Request, error) {
		// proxyaudit sends through the client, past the --rate limiter
		if err := request.Wait(ctx); err != nil {
			return nil, err
		}
		u, err := url.Parse(target)
		if err != nil {
			return nil, err
		}
		probe, err := op.Clone()
		if err != nil {
			return nil, err
		}
		probe.URL = *u

		// a CORS preflight carries neither body nor credentials
		if method == http.MethodOptions {
			probe.Method, probe.Body, probe.Cookies = method, nil, nil
			probe.Header.Del("Authorization")
			return probe.NewHTTPRequest(ctx)
		}
		return probe.NewHTTPRequest(ctx, auth.RequestMutators(op.PrimarySecurityScheme())...)
	}
}
