package discover

import (
	"errors"
	"net/http"
	"net/url"

	"github.com/cerberauth/cobracurl"
	"github.com/cerberauth/harnessx"
	internalCmd "github.com/cerberauth/vulnapi/internal/cmd"
	"github.com/cerberauth/vulnapi/scan"
	"github.com/cerberauth/vulnapi/scenario"
	"github.com/cerberauth/x/telemetryx"
	"github.com/schollz/progressbar/v3"
	"github.com/spf13/cobra"
)

func NewAPICmd() (apiCmd *cobra.Command) {
	apiCmd = &cobra.Command{
		Use:   "api [url]",
		Short: "Discover api endpoints and server information",
		Args:  cobra.ExactArgs(1),
		Run: func(cmd *cobra.Command, args []string) {
			ctx := cmd.Context()

			if args[0] == "" {
				telemetryx.Fatal(cmd, telemetryx.Reason(errors.New("url is required"), "url-is-required"))
			}

			rawUrl, err := cobracurl.NormalizeURL(args[0])
			if err != nil {
				telemetryx.Fatal(cmd, telemetryx.Reason(err, "invalid-url"))
			}
			parsedUrl, err := url.Parse(rawUrl)
			if err != nil {
				telemetryx.Fatal(cmd, telemetryx.Reason(err, "invalid-url"))
			}

			client, err := internalCmd.NewHTTPClientFromCmd(cmd)
			if err != nil {
				telemetryx.Fatal(cmd, telemetryx.Reason(err, "invalid-client"))
			}
			headers, cookies, err := cobracurl.BuildRequestHeaders(cmd)
			if err != nil {
				telemetryx.Fatal(cmd, telemetryx.Reason(err, "error-building-request-headers"))
			}
			client = client.WithHeader(headers).WithCookies(cookies)

			engine := harnessx.New()
			shortCircuit, budget, err := internalCmd.ResolveShortCircuit(cmd)
			if err != nil {
				telemetryx.Fatal(cmd, telemetryx.Reason(err, "invalid-scan"))
			}

			s, err := scenario.NewDiscoverAPIScan(ctx, engine, http.MethodGet, parsedUrl, client, &scan.ScanOptions{
				ToolVersion:        internalCmd.Version(cmd),
				AllowUnsafeMethods: internalCmd.GetAllowUnsafeMethods(),
				IncludeScans:       internalCmd.GetIncludeScans(),
				ExcludeScans:       internalCmd.GetExcludeScans(),
				ShortCircuit:       shortCircuit,
				Budget:             budget,
			})
			if err != nil {
				telemetryx.Fatal(cmd, telemetryx.Reason(err, "invalid-scan"))
			}

			var bar *progressbar.ProgressBar
			if !internalCmd.GetNoProgress() {
				bar = internalCmd.NewProgressBar(len(s.GetOperationsScans()))
				// nolint:errcheck
				defer bar.Finish()
			}
			reporter, _, err := s.Execute(ctx, func(operationScan *scan.OperationScan) {
				if bar != nil {
					// nolint:errcheck
					bar.Add(1)
				}
			})
			if err != nil {
				telemetryx.Fatal(cmd, telemetryx.Reason(err, "error-executing-scan"))
			}

			internalCmd.PrintRetries(cmd, client)
			if err := internalCmd.WriteReport(ctx, cmd, reporter, nil); err != nil {
				telemetryx.Fatal(cmd, telemetryx.Reason(err, "error-printing-report"))
			}

		},
	}

	internalCmd.AddCommonArgs(apiCmd)

	return apiCmd
}
