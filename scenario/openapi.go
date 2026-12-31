package scenario

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"

	"github.com/cerberauth/harnessx"
	"github.com/cerberauth/vulnapi/internal/operation"
	"github.com/cerberauth/vulnapi/internal/request"
	"github.com/cerberauth/vulnapi/openapi"
	"github.com/cerberauth/vulnapi/scan"
)

func NewOpenAPIScan(ctx context.Context, engine *harnessx.Engine, openapi *openapi.OpenAPI, securitySchemesValues *openapi.SecuritySchemeValues, client *request.Client, opts *scan.ScanOptions) (*scan.Scan, error) {
	if client == nil {
		client = request.NewClient(request.NewClientOptions{})
	}

	securitySchemes, err := openapi.SecuritySchemeMap(ctx, securitySchemesValues)
	if err != nil {
		return nil, err
	}
	for _, securityScheme := range securitySchemes {
		client.ClearSecurityScheme(securityScheme)
	}

	operations, err := openapi.Operations(ctx, client, securitySchemes)
	if err != nil {
		return nil, err
	}

	if len(operations) == 0 {
		return nil, errors.New("no operations found in the OpenAPI document")
	}
	if opts == nil {
		opts = &scan.ScanOptions{}
	}
	if !opts.DryRun {
		if err := checkHostsReachable(ctx, openapi.BaseUrl(), operations, client); err != nil {
			return nil, err
		}
	}
	if opts.Title == "" {
		opts.Title = "OpenAPI Scan"
	}

	opts.SkippedOperations = len(openapi.SkippedOperations())
	openapiScan, err := scan.NewScan(engine, operations, opts)
	if err != nil {
		return nil, err
	}
	WithAllCommonScans(openapiScan)

	return openapiScan, nil
}

// checkHostsReachable probes once each host the operations are on.
func checkHostsReachable(ctx context.Context, baseUrl *url.URL, operations operation.Operations, client *request.Client) error {
	probed := map[string]bool{}
	for _, op := range operations {
		host := op.URL.Scheme + "://" + op.URL.Host
		if probed[host] {
			continue
		}
		probed[host] = true

		target := host + "/"
		if baseUrl != nil && baseUrl.Scheme == op.URL.Scheme && baseUrl.Host == op.URL.Host {
			target = baseUrl.String()
		}
		probe, err := operation.NewOperation(http.MethodHead, target, nil, client)
		if err != nil {
			return err
		}
		if err := probe.IsReachable(ctx); err != nil {
			return fmt.Errorf("%s is unreachable: %w", host, err)
		}
	}
	return nil
}

// reachable probes op, unless the scan is only planned.
func reachable(ctx context.Context, op *operation.Operation, opts *scan.ScanOptions) error {
	if opts != nil && opts.DryRun {
		return nil
	}
	return op.IsReachable(ctx)
}
