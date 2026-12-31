package scenario

import (
	"context"
	"errors"

	"github.com/cerberauth/harnessx"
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
	if err := operations[0].IsReachable(ctx); err != nil {
		return nil, err
	}

	if opts == nil {
		opts = &scan.ScanOptions{}
	}
	if opts.Title == "" {
		opts.Title = "OpenAPI Scan"
	}

	openapiScan, err := scan.NewScan(engine, operations, opts)
	if err != nil {
		return nil, err
	}
	WithAllCommonScans(openapiScan)

	return openapiScan, nil
}
