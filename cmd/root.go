package cmd

import (
	"context"
	"os"

	"github.com/getargvio/argvio-go/cobrasdk"
	"github.com/spf13/cobra"

	configcmd "github.com/cerberauth/vulnapi/cmd/config"
	"github.com/cerberauth/vulnapi/cmd/discover"
	"github.com/cerberauth/vulnapi/cmd/jwt"
	"github.com/cerberauth/vulnapi/cmd/scan"
	"github.com/cerberauth/vulnapi/cmd/serve"
	internalCmd "github.com/cerberauth/vulnapi/internal/cmd"
	vulnapiscan "github.com/cerberauth/vulnapi/scan"
	"github.com/cerberauth/vulnapi/scan/checks"
	"github.com/cerberauth/x/telemetryx"
)

// argvioAPIKey is vulnapi's public_ingest-scoped Argvio API key, selecting the
// "vulnapi" tenant its usage analytics land in. It is not committed: the release
// build injects it with -ldflags -X from the ARGVIO_API_KEY secret, and a build
// without one reports nothing.
var argvioAPIKey string

var (
	sqaOptOut    bool
	otelShutdown func(context.Context) error
)

var name = "vulnapi"

// NewRootCmd returns the vulnapi command. Its scans run the checks of vulnapi
// and extensions.
func NewRootCmd(projectVersion, commit, date string, extensions ...vulnapiscan.Registration) (cmd *cobra.Command) {
	registry := checks.NewRegistry(extensions...)
	versionCmd := newVersionCmd(projectVersion, commit, date)

	rootCmd := &cobra.Command{
		Use:     name,
		Version: projectVersion + " (commit=" + commit + ", built=" + date + ")",
		Short:   name,
		Annotations: map[string]string{
			internalCmd.VersionAnnotation: projectVersion,
		},
		PersistentPreRun: func(cmd *cobra.Command, args []string) {
			if !sqaOptOut {
				otelShutdown, _ = telemetryx.New(cmd.Context(), name, projectVersion, telemetryx.WithCommit(commit), telemetryx.WithBuildDate(date))
			}
		},
		PersistentPostRun: func(cmd *cobra.Command, args []string) {
			if otelShutdown != nil {
				_ = otelShutdown(cmd.Context())
				otelShutdown = nil
			}
		},
	}
	rootCmd.AddCommand(versionCmd)
	rootCmd.AddCommand(discover.NewDiscoverCmd(extensions...))
	rootCmd.AddCommand(scan.NewScanCmd(extensions...))
	rootCmd.AddCommand(jwt.NewJWTCmd())
	rootCmd.AddCommand(serve.NewServeCmd(extensions...))
	rootCmd.AddCommand(configcmd.NewConfigCmd())
	rootCmd.AddCommand(newCatalogCmd(registry))
	rootCmd.AddCommand(newChecksCmd(registry))

	internalCmd.AddConfigFlags(rootCmd.PersistentFlags())
	rootCmd.PersistentFlags().BoolVarP(&sqaOptOut, "sqa-opt-out", "", false, "Opt out of sending anonymous usage statistics and crash reports to help improve the tool")

	markFindings(rootCmd)

	return rootCmd
}

// Execute runs the vulnapi command, with the checks of extensions on top of its
// own, and exits with its status.
func Execute(projectVersion, commit, date string, extensions ...vulnapiscan.Registration) {
	c := NewRootCmd(projectVersion, commit, date, extensions...)
	argvioShutdown := telemetryx.Instrument(c, projectVersion, argvioAPIKey, telemetryx.WithExitCode(commandExitCode))
	defer func() {
		_ = argvioShutdown(context.Background())
		if otelShutdown != nil {
			_ = otelShutdown(context.Background())
			otelShutdown = nil
		}
	}()

	if err := telemetryx.Execute(c); err != nil {
		_ = argvioShutdown(context.Background())
		if otelShutdown != nil {
			_ = otelShutdown(context.Background())
			otelShutdown = nil
		}

		_, _ = os.Stderr.WriteString(err.Error() + "\n")
		// nolint: gocritic // false positive
		os.Exit(exitCode(c, os.Args[1:]))
	}
}

// markFindings says that a scan or discovery exiting because it found
// vulnerabilities did not fail.
func markFindings(command *cobra.Command) {
	if isScan(command) {
		cobrasdk.MarkVerdict(command, internalCmd.ExitFindings)
	}
	for _, sub := range command.Commands() {
		markFindings(sub)
	}
}

// isScan says whether command is the scan or discover command, or one of theirs.
func isScan(command *cobra.Command) bool {
	for ; command.HasParent(); command = command.Parent() {
		if parent := command.Parent(); !parent.HasParent() && (command.Name() == "scan" || command.Name() == "discover") {
			return true
		}
	}
	return false
}

// exitCode returns the exit status of the command args name, which failed.
func exitCode(root *cobra.Command, args []string) int {
	command, _, err := root.Find(args)
	if err != nil {
		return 1
	}
	return commandExitCode(command, err)
}

// commandExitCode returns the exit status of a command which failed: a scan
// which could not run is told apart from one which found issues.
func commandExitCode(command *cobra.Command, _ error) int {
	if isScan(command) {
		return internalCmd.ExitFailure
	}
	return 1
}
