package scenario

import (
	"context"
	"errors"
	"net/http"
	"net/url"

	"github.com/cerberauth/harnessx"
	"github.com/cerberauth/vulnapi/auth"
	"github.com/cerberauth/vulnapi/operation"
	"github.com/cerberauth/vulnapi/request"
	"github.com/cerberauth/vulnapi/scan"
)

func NewGraphQLScan(ctx context.Context, engine *harnessx.Engine, u *url.URL, client *request.Client, opts *scan.ScanOptions) (*scan.Scan, error) {
	if u == nil {
		return nil, errors.New("url is required")
	}

	if client == nil {
		client = request.NewClient(request.NewClientOptions{})
	}

	securityScheme, err := clientSecurityScheme(context.Background(), client)
	if err != nil {
		return nil, err
	}

	var securitySchemes []*auth.SecurityScheme
	if securityScheme != nil {
		securitySchemes = []*auth.SecurityScheme{securityScheme}
	} else {
		securitySchemes = []*auth.SecurityScheme{auth.MustNewNoAuthSecurityScheme()}
	}
	client.ClearSecuritySchemes(securitySchemes)

	u, err = normalizeURL(u)
	if err != nil {
		return nil, err
	}
	op, err := operation.NewOperation(http.MethodPost, u.String(), nil, client)
	if err != nil {
		return nil, err
	}
	op.SetSecuritySchemes(securitySchemes)

	if err := reachable(ctx, op, opts); err != nil {
		return nil, err
	}

	opts = opts.Clone()
	if opts.Title == "" {
		opts.Title = "GraphQL Scan"
	}

	operations := operation.Operations{op}
	graphqlScan, err := scan.NewScan(engine, operations, opts)
	if err != nil {
		return nil, err
	}

	return AddChecks(graphqlScan, scan.KindGraphQL), nil
}
