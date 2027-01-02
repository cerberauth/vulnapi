package cmd

import (
	"github.com/cerberauth/cobracurl"
	jwtcrackcheckbase "github.com/cerberauth/jwtop/jwt/crack/checkbase"
	"github.com/cerberauth/vulnapi/scan"
	cobrareportx "github.com/cerberauth/x/cobrax/reportx"
	"github.com/spf13/cobra"
)

// RegisterClientFlags registers the flags configuring the HTTP client, for the
// commands which do not take curl flags.
func RegisterClientFlags(cmd *cobra.Command) {
	cobracurl.RegisterClientFlags(cmd.Flags())
	cobracurl.RegisterHeaderFlags(cmd.Flags())
	cobracurl.RegisterAuthFlags(cmd.Flags())
	cobracurl.RegisterRateFlag(cmd.Flags())
	// -r is curl's --range, so scan curl and graphql do not take the alias
	cmd.Flags().StringP("rate-limit", "r", "", "Rate limit for requests (e.g. 10/s, 1/m)")
	if err := cmd.Flags().MarkDeprecated("rate-limit", "use --rate instead"); err != nil {
		panic(err)
	}
}

// RegisterFlags registers the flags every scan and discover command shares and
// returns the options they set.
func RegisterFlags(cmd *cobra.Command) *Options {
	o := &Options{ShortCircuit: "off"}
	flags := cmd.Flags()

	RegisterMaxConcurrencyFlag(cmd)
	registerLogFlags(cmd)
	flags.BoolVar(&o.DryRun, "dry-run", false, "Print what the scan would do, without sending any request to the target")

	flags.StringArrayVar(&o.IncludeScans, "scans", nil, "Include specific scans")
	flags.StringArrayVar(&o.ExcludeScans, "exclude-scans", nil, "Exclude specific scans")

	flags.StringVar(&o.JWT.HMACSecret, "jwt-secret", "", "Known HMAC secret of the JWT under test, used to re-sign mutated tokens (e.g. for jwt.fuzz)")
	flags.StringVar(&o.JWT.OtherAudienceToken, "jwt-other-audience-token", "", "Validly signed JWT issued for another audience, sent by jwt.audience_not_validated")
	flags.StringVar(&o.JWT.OtherIssuerToken, "jwt-other-issuer-token", "", "Validly signed JWT issued by another issuer of the same identity provider, sent by jwt.issuer_not_validated")
	flags.DurationVar(&o.JWT.MaxTokenLifetime, "jwt-max-lifetime", jwtcrackcheckbase.DefaultMaxTokenLifetime, "JWT lifetime above which jwt.long_lifetime reports the token")

	cobrareportx.RegisterFormatFlags(cmd)
	cobrareportx.RegisterTransportFlags(cmd)

	flags.BoolVar(&o.NoProgress, "no-progress", false, "Disable progress output")
	flags.Float64Var(&o.SeverityThreshold, "severity-threshold", 1, "CVSS score from which a finding makes the command exit with status 1")
	if err := flags.MarkDeprecated("severity-threshold", "use --fail-on instead"); err != nil {
		panic(err)
	}
	flags.StringVar(&o.FailOn, "fail-on", "", "Exit with status 1 on a finding of this severity or higher: none, low, medium, high or critical (default: CVSS 1; any finding with --scans or --only-scans-above-threshold)")
	flags.StringVar(&o.MinSeverityLevel, "min-severity", "", "Lowest severity shown in the terminal report: low, medium, high or critical; files and --report-url get every finding")
	flags.BoolVar(&o.FailOnError, "fail-on-error", false, "Exit with status 2 when checks errored")
	flags.BoolVar(&o.OnlyScansAboveThreshold, "only-scans-above-threshold", false, "Only run checks that could reach the --fail-on level; exits on any finding since all of them do")
	flags.BoolVar(&o.AllowUnsafeMethods, "allow-unsafe-methods", false, "Allow checks to send unsafe HTTP methods (POST, PUT, PATCH, DELETE) with valid credentials")
	flags.StringVar((*string)(&o.ShortCircuit), "short-circuit", "off", "Skip checks whose findings are already found on the operation: off, shadow (run every check and record what would be skipped) or on")
	flags.IntVar(&o.Budget, "budget", 0, "Maximum number of requests the scan may send, cheapest and most useful checks first (0 = unlimited)")
	cobrareportx.RegisterConfidenceFlag(cmd)

	return o
}

// FilterScans drops the empty scan patterns.
func FilterScans(scans []string) []string {
	var filtered []string
	for _, s := range scans {
		if s != "" {
			filtered = append(filtered, s)
		}
	}
	return filtered
}

// ScanOptions returns the options of the scans to run.
func (o *Options) ScanOptions() *scan.ScanOptions {
	return &scan.ScanOptions{
		Registry:           o.Registry,
		ToolVersion:        o.ToolVersion,
		AllowUnsafeMethods: o.AllowUnsafeMethods,
		IncludeScans:       o.IncludeScans,
		ExcludeScans:       o.ExcludeScans,
		MinSeverity:        o.MinSeverity(),
		Operations:         o.Operations,
		SkipUnknownScans:   o.ScansFromConfig,
		ShortCircuit:       o.ShortCircuit,
		Budget:             o.Budget,
		JWT:                o.JWT,
		Logger:             o.Logger,
		DryRun:             o.DryRun,

		RequiredOperationMatches: o.FlagOperations,
	}
}
