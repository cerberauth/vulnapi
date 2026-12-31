package discover

import (
	"context"

	"github.com/cerberauth/cobracurl"
	"github.com/cerberauth/harnessx"
	internalCmd "github.com/cerberauth/vulnapi/internal/cmd"
	"github.com/cerberauth/vulnapi/request"
	"github.com/cerberauth/vulnapi/scan"
	"github.com/cerberauth/vulnapi/scenario"
	"github.com/cerberauth/x/telemetryx"
	"github.com/spf13/cobra"
)

func NewDomainCmd(registry *scan.Registry) (domainCmd *cobra.Command) {
	var options *internalCmd.Options

	domainCmd = &cobra.Command{
		Use:   "domain [domain]",
		Short: "Discover subdomains with API endpoints",
		Args:  cobra.ExactArgs(1),
		RunE: internalCmd.RunE(func(cmd *cobra.Command, args []string) error {
			domain := args[0]
			if err := options.Validate(cmd); err != nil {
				return telemetryx.Reason(err, "invalid-scan")
			}
			options.ReportTarget = domain

			return internalCmd.RunScan(cmd, options, func(ctx context.Context, client *request.Client) ([]*scan.Scan, error) {
				headers, cookies, err := cobracurl.BuildRequestHeaders(cmd)
				if err != nil {
					return nil, telemetryx.Reason(err, "error-building-request-headers")
				}
				client = client.WithHeader(headers).WithCookies(cookies)

				cmd.PrintErrf("Discovering APIs for %s\n", domain)
				scans, err := scenario.NewDiscoverDomainsScan(ctx, harnessx.New(), domain, client, options.ScanOptions())
				if err != nil {
					return nil, telemetryx.Reason(err, "invalid-scan")
				}
				cmd.PrintErrf("Found %d Domains\n", len(scans))
				return scans, nil
			})
		}),
	}

	internalCmd.RegisterClientFlags(domainCmd)
	options = internalCmd.RegisterFlags(domainCmd)
	options.Registry = registry

	return domainCmd
}
