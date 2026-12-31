package cmd

import (
	"fmt"
	"time"

	"github.com/cerberauth/cobracurl"
	"github.com/cerberauth/vulnapi/internal/request"
	"github.com/cerberauth/vulnapi/internal/telemetry"
	"github.com/spf13/cobra"
)

// DefaultHTTPTimeout is the overall request timeout applied when --max-time is not set.
const DefaultHTTPTimeout = 30 * time.Second

// VersionAnnotation is the root command annotation holding the vulnapi
// version, used in the default User-Agent.
const VersionAnnotation = "version"

// Version returns the vulnapi version cmd runs with.
func Version(cmd *cobra.Command) string {
	return cmd.Root().Annotations[VersionAnnotation]
}

// UserAgent returns the default User-Agent for requests sent by cmd.
func UserAgent(cmd *cobra.Command) string {
	if version := Version(cmd); version != "" {
		return request.DefaultUserAgent + "/" + version
	}
	return request.DefaultUserAgent
}

func NewHTTPClientFromCmd(cmd *cobra.Command) (*request.Client, error) {
	httpClient, err := cobracurl.BuildClient(cmd, cobracurl.WithDefaultTimeout(DefaultHTTPTimeout))
	if err != nil {
		return nil, err
	}

	// Report the outcome of every request the scan sends (status, error class,
	// duration) to Argvio.
	httpClient.Transport = telemetry.WrapTransport(httpClient.Transport)

	// Deprecated: --rate-limit is deprecated in favour of cobracurl's --rate flag.
	// Forward the value so existing usages keep working.
	if cmd.Flags().Changed("rate-limit") {
		rateLimit, _ := cmd.Flags().GetString("rate-limit")
		_ = cmd.Flags().Set("rate", rateLimit)
	}

	limiter, err := cobracurl.BuildRateLimiter(cmd)
	if err != nil {
		return nil, err
	}

	client := request.NewClientFromHTTPClient(httpClient, limiter).WithUserAgent(UserAgent(cmd))
	if cmd.Flags().Lookup("max-concurrency") != nil {
		maxConcurrency, err := cmd.Flags().GetInt("max-concurrency")
		if err != nil {
			return nil, err
		}
		client.SetMaxConcurrency(maxConcurrency)
	}
	return client, nil
}

// RegisterMaxConcurrencyFlag registers --max-concurrency.
func RegisterMaxConcurrencyFlag(cmd *cobra.Command) {
	cmd.Flags().Int("max-concurrency", 0, fmt.Sprintf("Maximum number of requests in flight per host (0 derives it from --rate, up to %d)", request.MaxConcurrency))
}

// PrintRetries tells on stderr how many requests the target throttled.
func PrintRetries(cmd *cobra.Command, client *request.Client) {
	if retries := client.Retries(); retries > 0 {
		cmd.PrintErrf("Info: %d request(s) sent again after the target throttled them\n", retries)
	}
}
