package scan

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

func NewGraphQLScanCmd(registry *scan.Registry) (scanCmd *cobra.Command) {
	var options *internalCmd.Options

	scanCmd = &cobra.Command{
		Use:   "graphql [endpoint]",
		Short: "GraphQL scan",
		Args:  cobra.MaximumNArgs(1),
		RunE: internalCmd.RunE(func(cmd *cobra.Command, args []string) error {
			if err := resolveOptions(cmd, options); err != nil {
				return err
			}
			var configTarget string
			if target := options.Target(); target != nil {
				configTarget = target.GraphQL
			}
			endpoint, err := targetArg(args, configTarget, "GraphQL endpoint")
			if err != nil {
				return err
			}

			req, err := cobracurl.BuildRequest(cmd, []string{endpoint})
			if err != nil {
				return err
			}

			return internalCmd.RunScan(cmd, options, func(ctx context.Context, client *request.Client) ([]*scan.Scan, error) {
				headers, err := options.TargetHeaders(ctx, req.Header)
				if err != nil {
					return nil, telemetryx.Reason(err, "invalid-configuration")
				}
				client = client.WithHeader(headers).WithCookies(req.Cookies())
				if _, err := internalCmd.ApplyAuthFlags(cmd, client); err != nil {
					return nil, telemetryx.Reason(err, "invalid-auth-flags")
				}

				s, err := scenario.NewGraphQLScan(ctx, harnessx.New(), req.URL, client, options.ScanOptions())
				if err != nil {
					return nil, telemetryx.Reason(err, "invalid-scenario")
				}
				return []*scan.Scan{s}, nil
			})
		}),
	}

	cobracurl.RegisterFlags(scanCmd.Flags())
	options = internalCmd.RegisterFlags(scanCmd)
	options.Registry = registry
	internalCmd.AddCallbackFlags(scanCmd)
	internalCmd.AddIntrusiveFlags(scanCmd)
	internalCmd.AddAuthFlags(scanCmd)

	return scanCmd
}
