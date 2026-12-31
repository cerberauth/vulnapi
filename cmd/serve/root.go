package serve

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/cerberauth/cobracurl"
	internalCmd "github.com/cerberauth/vulnapi/internal/cmd"
	"github.com/cerberauth/vulnapi/scan"
	"github.com/cerberauth/vulnapi/scan/checks"
	"github.com/cerberauth/vulnapi/server"
	"github.com/cerberauth/x/telemetryx"
	"github.com/spf13/cobra"
)

// TokenEnv holds the static bearer token clients of the server send.
const TokenEnv = "VULNAPI_SERVER_TOKEN" //nolint:gosec // the name of a variable

// credentials reads the name=VARIABLE flags, so that no secret is passed on
// the command line.
func credentials(flags []string) (map[string]string, error) {
	values := make(map[string]string, len(flags))
	for _, flag := range flags {
		name, variable, ok := strings.Cut(flag, "=")
		if !ok || name == "" || variable == "" {
			return nil, fmt.Errorf("invalid --credential %q: expected name=VARIABLE", flag)
		}
		value := os.Getenv(variable)
		if value == "" {
			return nil, fmt.Errorf("--credential %s: the environment variable %s is empty", name, variable)
		}
		values[name] = value
	}
	return values, nil
}

// NewServeCmd returns the command, running the checks of vulnapi and of
// extensions.
func NewServeCmd(extensions ...scan.Registration) (serveCmd *cobra.Command) {
	var (
		listen          string
		allowedTargets  []string
		credentialFlags []string
		jwtIssuer       string
		jwtAudience     string
		jwtJWKSURL      string
		workers         int
		queueSize       int
		budget          int
		rateFlag        string
		jobTimeout      time.Duration
		ttl             time.Duration
	)

	serveCmd = &cobra.Command{
		Use:   "serve",
		Short: "Run scans requested over HTTP",
		Long: "Run scans requested over HTTP: submit a job, poll its status and download its report.\n\n" +
			"Clients authenticate with the bearer token of " + TokenEnv + ", or with a JWT (--jwt-issuer and --jwt-audience). " +
			"Without authentication, the server only listens on the loopback interface. " +
			"Scans only send requests to the --allow-target hosts.",
		Args: cobra.NoArgs,
		RunE: internalCmd.RunE(func(cmd *cobra.Command, args []string) error {
			config := server.Config{
				Registry:       checks.NewRegistry(extensions...),
				AllowedTargets: allowedTargets,
				Token:          os.Getenv(TokenEnv),
				Workers:        workers,
				QueueSize:      queueSize,
				Budget:         budget,
				JobTimeout:     jobTimeout,
				TTL:            ttl,
				Version:        internalCmd.Version(cmd),
				Logger:         slog.New(slog.NewTextHandler(cmd.ErrOrStderr(), nil)),
			}
			if jwtIssuer != "" || jwtAudience != "" {
				config.JWT = &server.JWTConfig{Issuer: jwtIssuer, Audience: jwtAudience, JWKSURL: jwtJWKSURL}
			}
			limiter, _, err := cobracurl.ParseRate(rateFlag)
			if err != nil {
				return telemetryx.Reason(err, "invalid-flags")
			}
			if limiter == nil {
				return telemetryx.Reason(errors.New("--rate is required"), "invalid-flags")
			}
			config.Rate = limiter.Limit()
			if config.Credentials, err = credentials(credentialFlags); err != nil {
				return telemetryx.Reason(err, "invalid-flags")
			}

			ctx, stop := signal.NotifyContext(cmd.Context(), os.Interrupt, syscall.SIGTERM)
			defer stop()

			s, err := server.New(ctx, config)
			if err != nil {
				return telemetryx.Reason(err, "invalid-flags")
			}
			listener, err := (&net.ListenConfig{}).Listen(context.WithoutCancel(ctx), "tcp", listen)
			if err != nil {
				return telemetryx.Reason(err, "listen-error")
			}
			cmd.PrintErrln("Listening on " + listener.Addr().String())
			return s.Serve(ctx, listener)
		}),
	}

	flags := serveCmd.Flags()
	flags.StringVar(&listen, "listen", "127.0.0.1:8080", "Address to listen on")
	flags.StringArrayVar(&allowedTargets, "allow-target", nil, "Host scans can send requests to: host, host:port or *.domain (repeatable, required)")
	flags.StringArrayVar(&credentialFlags, "credential", nil, "Credential jobs can refer to, as name=ENVIRONMENT_VARIABLE (repeatable)")
	flags.StringVar(&jwtIssuer, "jwt-issuer", "", "Issuer of the JWTs clients authenticate with")
	flags.StringVar(&jwtAudience, "jwt-audience", "", "Audience of the JWTs clients authenticate with")
	flags.StringVar(&jwtJWKSURL, "jwt-jwks-url", "", "Keys of the issuer (found through OpenID Connect discovery when empty)")
	flags.IntVar(&workers, "workers", 2, "Number of scans running at once")
	flags.IntVar(&queueSize, "queue", 16, "Number of scans which can wait")
	flags.IntVar(&budget, "budget", 2000, "Maximum number of requests of a scan")
	flags.StringVar(&rateFlag, "rate", "10/s", "Maximum request rate of a scan")
	flags.DurationVar(&jobTimeout, "job-timeout", 30*time.Minute, "Maximum duration of a scan")
	flags.DurationVar(&ttl, "ttl", time.Hour, "How long finished scans are kept")

	return serveCmd
}
