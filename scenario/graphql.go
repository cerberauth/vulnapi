package scenario

import (
	"context"
	"errors"
	"net/http"
	"net/url"

	"github.com/cerberauth/harnessx"
	"github.com/cerberauth/vulnapi/internal/auth"
	"github.com/cerberauth/vulnapi/internal/operation"
	"github.com/cerberauth/vulnapi/internal/request"
	"github.com/cerberauth/vulnapi/scan"
	introspectionenabled "github.com/cerberauth/vulnapi/scan/graphql/introspection_enabled"
)

// GraphQLChecks returns the checks a GraphQL scan runs on top of CommonChecks.
func GraphQLChecks() []harnessx.Check {
	return []harnessx.Check{introspectionenabled.Check}
}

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

	if opts == nil {
		opts = &scan.ScanOptions{}
	}
	if opts.Title == "" {
		opts.Title = "GraphQL Scan"
	}

	operations := operation.Operations{op}
	graphqlScan, err := scan.NewScan(engine, operations, opts)
	if err != nil {
		return nil, err
	}

	WithAllCommonScans(graphqlScan)
	for _, check := range GraphQLChecks() {
		graphqlScan.AddCheck(check)
	}

	return graphqlScan, nil
}
