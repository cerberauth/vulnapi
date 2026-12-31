package scenario

import (
	"context"
	"errors"
	"net/url"

	"github.com/cerberauth/harnessx"
	"github.com/cerberauth/vulnapi/operation"
	"github.com/cerberauth/vulnapi/request"
	"github.com/cerberauth/vulnapi/scan"
)

func NewDiscoverAPIScan(ctx context.Context, engine *harnessx.Engine, method string, u *url.URL, client *request.Client, opts *scan.ScanOptions) (*scan.Scan, error) {
	if u == nil {
		return nil, errors.New("url is required")
	}

	if client == nil {
		client = request.NewClient(request.NewClientOptions{})
	}

	u, err := normalizeURL(u)
	if err != nil {
		return nil, err
	}
	op, err := operation.NewOperation(method, u.String(), nil, client)
	if err != nil {
		return nil, err
	}

	if err := reachable(ctx, op, opts); err != nil {
		return nil, err
	}

	operations := operation.Operations{op}
	urlScan, err := scan.NewScan(engine, operations, opts)
	if err != nil {
		return nil, err
	}

	return AddChecks(urlScan, scan.KindDiscovery), nil
}
