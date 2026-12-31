package scenario

import (
	"bytes"
	"context"
	"errors"
	"net/url"

	"github.com/cerberauth/harnessx"
	"github.com/cerberauth/vulnapi/internal/auth"
	"github.com/cerberauth/vulnapi/internal/operation"
	"github.com/cerberauth/vulnapi/internal/request"
	"github.com/cerberauth/vulnapi/scan"
)

func NewURLScan(ctx context.Context, engine *harnessx.Engine, method string, u *url.URL, data string, client *request.Client, opts *scan.ScanOptions) (*scan.Scan, error) {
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

	body := bytes.NewBuffer([]byte(data))
	u, err = normalizeURL(u)
	if err != nil {
		return nil, err
	}
	op, err := operation.NewOperation(method, u.String(), body, client)
	if err != nil {
		return nil, err
	}
	op.GenerateID()
	op.SetSecuritySchemes(securitySchemes)

	if err := reachable(ctx, op, opts); err != nil {
		return nil, err
	}

	if opts == nil {
		opts = &scan.ScanOptions{}
	}
	if opts.Title == "" {
		opts.Title = "cURL Scan"
	}

	operations := operation.Operations{op}
	urlScan, err := scan.NewScan(engine, operations, opts)
	if err != nil {
		return nil, err
	}

	WithAllCommonScans(urlScan)
	return urlScan, nil
}
