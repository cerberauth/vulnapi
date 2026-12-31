package cmd

import (
	"fmt"
	"io"
	"log/slog"
	"strings"
	"text/tabwriter"

	"github.com/cerberauth/vulnapi/internal/request"
	"github.com/cerberauth/vulnapi/scan"
	"github.com/spf13/cobra"
)

const (
	logFormatText = "text"
	formatJSON    = "json"
)

// registerLogFlags registers --verbose, --debug and --log-format. scan curl and
// graphql already have the --verbose flag of curl.
func registerLogFlags(cmd *cobra.Command) {
	flags := cmd.Flags()
	if flags.Lookup("verbose") == nil {
		flags.BoolP("verbose", "v", false, "Make the operation more talkative")
	}
	flags.Bool("debug", false, "Also log every request and response, credentials redacted")
	flags.String("log-format", logFormatText, "Format of the logs written to stderr: text or json")
}

// newLogger returns the logger of cmd, writing to stderr: warnings only, the
// outcome of checks with --verbose, and requests too with --debug.
func newLogger(cmd *cobra.Command) (*slog.Logger, error) {
	level := slog.LevelWarn
	if verbose, _ := cmd.Flags().GetBool("verbose"); verbose {
		level = slog.LevelInfo
	}
	if debug, _ := cmd.Flags().GetBool("debug"); debug {
		level = slog.LevelDebug
	}
	options := &slog.HandlerOptions{Level: level}

	switch format, _ := cmd.Flags().GetString("log-format"); format {
	case "", logFormatText:
		return slog.New(slog.NewTextHandler(cmd.ErrOrStderr(), options)), nil
	case formatJSON:
		return slog.New(slog.NewJSONHandler(cmd.ErrOrStderr(), options)), nil
	default:
		return nil, fmt.Errorf("--log-format must be one of: text, json")
	}
}

// secretFlags hold a credential which must not be logged.
var secretFlags = []string{
	"client-secret", "jwt-other-audience-token", "jwt-other-issuer-token", "jwt-secret", "login-data",
	"oauth2-bearer", "oauth2-password", "user",
}

func newRedactor(cmd *cobra.Command) *request.Redactor {
	redactor := request.NewRedactor()
	for _, name := range secretFlags {
		if flag := cmd.Flags().Lookup(name); flag != nil && flag.Changed {
			value := flag.Value.String()
			redactor.AddSecret(value)
			if _, password, ok := strings.Cut(value, ":"); ok {
				redactor.AddSecret(password)
			}
		}
	}
	if values, err := cmd.Flags().GetStringToString("security-schemes"); err == nil {
		for _, value := range values {
			redactor.AddSecret(value)
		}
	}
	return redactor
}

// redactCredentials tells redactor the names and values of the credentials the
// scans send.
func redactCredentials(redactor *request.Redactor, client *request.Client, scans []*scan.Scan) {
	for name := range client.Header {
		redactor.AddSecret(credentialValue(client.Header.Get(name), name))
	}
	for _, cookie := range client.Cookies {
		redactor.AddSecret(cookie.Value)
	}
	for _, s := range scans {
		for _, op := range s.Operations {
			for _, scheme := range op.SecuritySchemes() {
				redactor.AddName(scheme.GetName())
				for name, values := range scheme.GetHeaders() {
					redactor.AddName(name)
					redactor.AddSecret(credentialValue(strings.Join(values, ""), name))
				}
				for name, values := range scheme.GetQueryParams() {
					redactor.AddName(name)
					redactor.AddSecret(strings.Join(values, ""))
				}
				for _, cookie := range scheme.GetCookies() {
					redactor.AddName(cookie.Name)
					redactor.AddSecret(cookie.Value)
				}
			}
		}
	}
}

// credentialValue returns the secret part of the header value, empty for the
// headers which do not carry one.
func credentialValue(value string, name string) string {
	switch strings.ToLower(name) {
	case "authorization", "proxy-authorization":
		if _, credential, ok := strings.Cut(value, " "); ok {
			return credential
		}
		return value
	case "accept", "content-type", "user-agent", "origin", "host":
		return ""
	}
	return value
}

// printNotRun writes the table of the checks which were skipped or errored.
func printNotRun(out io.Writer, redactor *request.Redactor, outcomes []scan.CheckOutcome) {
	if len(outcomes) == 0 {
		return
	}
	w := tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)
	_, _ = fmt.Fprintln(w, "\nCHECK\tOPERATION\tSKIPPED OR ERRORED BECAUSE")
	for _, outcome := range outcomes {
		why := outcome.Reason
		if outcome.Error != "" {
			why = "error: " + redactor.String(outcome.Error)
		}
		_, _ = fmt.Fprintf(w, "%s\t%s\t%s\n", outcome.CheckID, outcome.Operation, why)
	}
	_ = w.Flush()
}
