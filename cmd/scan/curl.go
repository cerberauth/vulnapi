package scan

import (
	"context"
	"io"

	"github.com/cerberauth/cobracurl"
	"github.com/cerberauth/harnessx"
	internalCmd "github.com/cerberauth/vulnapi/internal/cmd"
	"github.com/cerberauth/vulnapi/request"
	"github.com/cerberauth/vulnapi/scan"
	"github.com/cerberauth/vulnapi/scenario"
	"github.com/cerberauth/x/telemetryx"
	"github.com/spf13/cobra"
)

func applyConfigRequest(cmd *cobra.Command, options *internalCmd.Options) string {
	target := options.Target()
	if target == nil || target.Request == nil {
		return ""
	}
	if target.Request.Method != "" && !cmd.Flags().Changed("request") {
		_ = cmd.Flags().Set("request", target.Request.Method)
	}
	if target.Request.Data != "" && !cmd.Flags().Changed("data") {
		_ = cmd.Flags().Set("data", target.Request.Data)
	}
	return target.Request.URL
}

func NewCURLScanCmd(registry *scan.Registry) (scanCmd *cobra.Command) {
	var options *internalCmd.Options

	scanCmd = &cobra.Command{
		Use:   "curl [URL]",
		Short: "CURL style Scan",
		Args:  cobra.MaximumNArgs(1),
		RunE: internalCmd.RunE(func(cmd *cobra.Command, args []string) error {
			if err := resolveOptions(cmd, options); err != nil {
				return err
			}
			url, err := targetArg(args, applyConfigRequest(cmd, options), "URL")
			if err != nil {
				return err
			}

			req, err := cobracurl.BuildRequest(cmd, []string{url})
			if err != nil {
				return err
			}

			var curlData string
			if req.Body != nil {
				bodyBytes, readErr := io.ReadAll(req.Body)
				if readErr != nil {
					return telemetryx.Reason(readErr, "error-reading-body")
				}
				curlData = string(bodyBytes)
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

				scanOptions := options.ScanOptions()
				internalCmd.ApplyIdentityFlags(cmd, nil, scanOptions)

				s, err := scenario.NewURLScan(ctx, harnessx.New(), req.Method, req.URL, curlData, client, scanOptions)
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
	internalCmd.AddIdentityFlags(scanCmd)
	internalCmd.AddIntrusiveFlags(scanCmd)
	internalCmd.AddAuthFlags(scanCmd)

	return scanCmd
}
