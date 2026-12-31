package scenario

import (
	"context"
	"errors"
	"net/url"

	"github.com/cerberauth/harnessx"
	"github.com/cerberauth/vulnapi/internal/operation"
	"github.com/cerberauth/vulnapi/internal/request"
	"github.com/cerberauth/vulnapi/scan"
	discoverablegraphql "github.com/cerberauth/vulnapi/scan/discover/discoverable_graphql"
	discoverableopenapi "github.com/cerberauth/vulnapi/scan/discover/discoverable_openapi"
	exposedfiles "github.com/cerberauth/vulnapi/scan/discover/exposed_files"
	exposedmanagementendpoints "github.com/cerberauth/vulnapi/scan/discover/exposed_management_endpoints"
	"github.com/cerberauth/vulnapi/scan/discover/fingerprint"
	"github.com/cerberauth/vulnapi/scan/discover/healthcheck"
	wellknown "github.com/cerberauth/vulnapi/scan/discover/well-known"
)

// DiscoverAPIChecks returns the checks an API discovery scan runs.
func DiscoverAPIChecks() []harnessx.Check {
	return []harnessx.Check{
		fingerprint.Check,
		discoverableopenapi.Check,
		discoverablegraphql.Check,
		exposedfiles.Check,
		exposedmanagementendpoints.Check,
		wellknown.Check,
		healthcheck.Check,
	}
}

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

	for _, check := range DiscoverAPIChecks() {
		urlScan.AddCheck(check)
	}

	return urlScan, nil
}
