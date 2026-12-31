package discover

import (
	"context"
	"errors"
	"net/http"
	"net/url"

	"github.com/cerberauth/cobracurl"
	"github.com/cerberauth/harnessx"
	internalCmd "github.com/cerberauth/vulnapi/internal/cmd"
	"github.com/cerberauth/vulnapi/request"
	"github.com/cerberauth/vulnapi/scan"
	"github.com/cerberauth/vulnapi/scenario"
	"github.com/cerberauth/x/telemetryx"
	"github.com/spf13/cobra"
)

func NewAPICmd(registry *scan.Registry) (apiCmd *cobra.Command) {
	var options *internalCmd.Options

	apiCmd = &cobra.Command{
		Use:   "api [url]",
		Short: "Discover api endpoints and server information",
		Args:  cobra.ExactArgs(1),
		RunE: internalCmd.RunE(func(cmd *cobra.Command, args []string) error {
			if args[0] == "" {
				return telemetryx.Reason(errors.New("url is required"), "url-is-required")
			}
			rawUrl, err := cobracurl.NormalizeURL(args[0])
			if err != nil {
				return telemetryx.Reason(err, "invalid-url")
			}
			parsedUrl, err := url.Parse(rawUrl)
			if err != nil {
				return telemetryx.Reason(err, "invalid-url")
			}
			if err := options.Validate(cmd); err != nil {
				return telemetryx.Reason(err, "invalid-scan")
			}

			return internalCmd.RunScan(cmd, options, func(ctx context.Context, client *request.Client) ([]*scan.Scan, error) {
				headers, cookies, err := cobracurl.BuildRequestHeaders(cmd)
				if err != nil {
					return nil, telemetryx.Reason(err, "error-building-request-headers")
				}
				client = client.WithHeader(headers).WithCookies(cookies)

				s, err := scenario.NewDiscoverAPIScan(ctx, harnessx.New(), http.MethodGet, parsedUrl, client, options.ScanOptions())
				if err != nil {
					return nil, telemetryx.Reason(err, "invalid-scan")
				}
				return []*scan.Scan{s}, nil
			})
		}),
	}

	internalCmd.RegisterClientFlags(apiCmd)
	options = internalCmd.RegisterFlags(apiCmd)
	options.Registry = registry

	return apiCmd
}
