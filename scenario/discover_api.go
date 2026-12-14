package scenario

import (
	"errors"
	"net/url"

	"github.com/cerberauth/harnessx"
	"github.com/cerberauth/vulnapi/internal/operation"
	"github.com/cerberauth/vulnapi/internal/request"
	"github.com/cerberauth/vulnapi/scan"
	discoverablegraphql "github.com/cerberauth/vulnapi/scan/discover/discoverable_graphql"
	discoverableopenapi "github.com/cerberauth/vulnapi/scan/discover/discoverable_openapi"
	exposedfiles "github.com/cerberauth/vulnapi/scan/discover/exposed_files"
	"github.com/cerberauth/vulnapi/scan/discover/fingerprint"
	"github.com/cerberauth/vulnapi/scan/discover/healthcheck"
	wellknown "github.com/cerberauth/vulnapi/scan/discover/well-known"
)

func NewDiscoverAPIScan(engine *harnessx.Engine, method string, u *url.URL, client *request.Client, opts *scan.ScanOptions) (*scan.Scan, error) {
	if u == nil {
		return nil, errors.New("url is required")
	}

	if client == nil {
		client = request.GetDefaultClient()
	}

	u, err := normalizeURL(u)
	if err != nil {
		return nil, err
	}
	op, err := operation.NewOperation(method, u.String(), nil, client)
	if err != nil {
		return nil, err
	}

	if err := op.IsReachable(); err != nil {
		return nil, err
	}

	operations := operation.Operations{op}
	urlScan, err := scan.NewScan(engine, operations, opts)
	if err != nil {
		return nil, err
	}

	urlScan.AddCheck(fingerprint.Check)
	urlScan.AddCheck(discoverableopenapi.Check)
	urlScan.AddCheck(discoverablegraphql.Check)
	urlScan.AddCheck(exposedfiles.Check)
	urlScan.AddCheck(wellknown.Check)
	urlScan.AddCheck(healthcheck.Check)

	return urlScan, nil
}
