package scan

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net/url"
	"os"
	"slices"
	"strings"

	"github.com/cerberauth/cobracurl"
	"github.com/cerberauth/harnessx"
	"github.com/cerberauth/vulnapi/config"
	internalCmd "github.com/cerberauth/vulnapi/internal/cmd"
	"github.com/cerberauth/vulnapi/openapi"
	"github.com/cerberauth/vulnapi/request"
	"github.com/cerberauth/vulnapi/scan"
	"github.com/cerberauth/vulnapi/scenario"
	"github.com/cerberauth/x/telemetryx"
	"github.com/spf13/cobra"
)

func oauth2TokenURL(doc *openapi.OpenAPI, schemeName string, password bool) string {
	if doc.Doc.Components == nil {
		return ""
	}
	scheme, ok := doc.Doc.Components.SecuritySchemes[schemeName]
	if !ok || scheme.Value == nil || scheme.Value.Flows == nil {
		return ""
	}
	flow := scheme.Value.Flows.ClientCredentials
	if password {
		flow = scheme.Value.Flows.Password
	}
	if flow == nil {
		return ""
	}
	return flow.TokenURL
}

func identitySchemeValues(ctx context.Context, cfg *config.Config, doc *openapi.OpenAPI, client *request.Client) (map[string]string, error) {
	if cfg == nil || len(cfg.Identities) == 0 {
		return nil, nil
	}
	name, identity := cfg.DefaultIdentity()
	if identity == nil {
		return nil, errors.New("identities: several identities are declared, name the one to scan with \"default\"")
	}
	return resolveIdentity(ctx, name, *identity, doc, client)
}

func resolveIdentity(ctx context.Context, name string, identity config.Identity, doc *openapi.OpenAPI, client *request.Client) (map[string]string, error) {
	values := make(map[string]string, len(identity.Schemes))
	for schemeName, credential := range identity.Schemes {
		password := credential.OAuth2 != nil && credential.OAuth2.Username != nil
		value, err := credential.Resolve(ctx, client.Client, oauth2TokenURL(doc, schemeName, password))
		if err != nil {
			return nil, fmt.Errorf("identities.%s.schemes.%s: %w", name, schemeName, err)
		}
		values[schemeName] = value
	}
	return values, nil
}

// applyIdentities sets the identities checks replay requests with: the ones of
// the configuration file other than the scanned one, in name order.
func applyIdentities(ctx context.Context, cfg *config.Config, doc *openapi.OpenAPI, client *request.Client, options *scan.ScanOptions) error {
	if cfg == nil {
		return nil
	}
	primary, identity := cfg.DefaultIdentity()
	if identity == nil {
		return nil
	}
	options.PrimaryIdentity = scan.Identity{Name: primary, Role: identity.Role}

	for _, name := range slices.Sorted(maps.Keys(cfg.Identities)) {
		if name == primary {
			continue
		}
		other := cfg.Identities[name]
		values, err := resolveIdentity(ctx, name, other, doc, client)
		if err != nil {
			return err
		}
		options.Identities = append(options.Identities, scan.Identity{Name: name, Role: other.Role, Values: values})
	}
	return nil
}

func serverList(servers []string) string {
	entries := make([]string, len(servers))
	for i, server := range servers {
		entries[i] = fmt.Sprintf("%d=%s", i, server)
	}
	return strings.Join(entries, ", ")
}

func securitySchemeNames(doc *openapi.OpenAPI) []string {
	if doc.Doc.Components == nil {
		return nil
	}
	return slices.Sorted(maps.Keys(doc.Doc.Components.SecuritySchemes))
}

func NewOpenAPIScanCmd(registry *scan.Registry) (scanCmd *cobra.Command) {
	var (
		securitySchemesValueArg map[string]string
		tokenStdin              bool
		serverUrl               string
		serverIndex             int
		strictSpec              bool
		includeOptionalParams   bool
		seed                    uint64
		allowExternalRefs       bool
		preferMediaType         string
	)

	var options *internalCmd.Options

	scanCmd = &cobra.Command{
		Use:   "openapi [OpenAPIPath]",
		Short: "OpenAPI Operations Scan",
		Args:  cobra.MaximumNArgs(1),
		RunE: internalCmd.RunE(func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			if err := resolveOptions(cmd, options); err != nil {
				return err
			}
			target := options.Target()

			var configTarget string
			if target != nil {
				configTarget = target.OpenAPI
			}
			openapiUrlOrPath, err := targetArg(args, configTarget, "OpenAPI")
			if err != nil {
				return err
			}

			var loadOptions []openapi.LoadOption
			if allowExternalRefs {
				loadOptions = append(loadOptions, openapi.WithExternalRefs())
			}
			doc, err := openapi.LoadOpenAPI(ctx, openapiUrlOrPath, loadOptions...)
			if err != nil {
				return telemetryx.Reason(err, "error-loading-openapi")
			}

			doc.IncludeOptionalParams = includeOptionalParams
			doc.PreferredMediaType = preferMediaType
			doc.SetSeed(seed)

			if serverUrl == "" && target != nil {
				serverUrl = target.Server
			}
			if serverUrl != "" {
				baseUrl, err := url.Parse(serverUrl)
				if err != nil || baseUrl.Scheme == "" || baseUrl.Host == "" {
					return telemetryx.Reason(fmt.Errorf("invalid --server-url %q: an absolute URL is required", serverUrl), "invalid-server-url")
				}
				if baseUrl.Path == "" {
					baseUrl.Path = "/"
				}
				doc.SetBaseUrl(baseUrl)
			} else if cmd.Flags().Changed("server-index") {
				if err := doc.SetServerIndex(serverIndex); err != nil {
					return telemetryx.Reason(err, "invalid-server-index")
				}
			} else if servers := doc.Servers(); len(servers) > 1 && doc.BaseUrl() != nil {
				cmd.PrintErrf("Note: scanning %s, select another server with --server-index: %s\n", doc.BaseUrl(), serverList(servers))
			}

			if err := doc.Validate(ctx); err != nil {
				return telemetryx.Reason(err, "invalid-openapi")
			}

			var validToken *string
			switch {
			case tokenStdin:
				validToken, err = readToken(os.Stdin)
				if err != nil {
					return telemetryx.Reason(err, "error-reading-token-from-stdin")
				}
			case !cmd.Flags().Changed("token-stdin") && isStdinOpen():
				// Deprecated: reading a piped token without --token-stdin.
				// Pass --token-stdin=false to skip it, e.g. in CI where
				// stdin can be an open pipe that never closes.
				if validToken, err = readToken(os.Stdin); err == nil {
					cmd.PrintErrln("Warning: reading the token from stdin without --token-stdin is deprecated; pass --token-stdin")
				}
			}

			return internalCmd.RunScan(cmd, options, func(ctx context.Context, client *request.Client) ([]*scan.Scan, error) {
				doc.Logger = options.Logger
				if err := doc.ValidateSpec(ctx); err != nil {
					if strictSpec {
						return nil, telemetryx.Reason(fmt.Errorf("invalid OpenAPI document: %w", err), "invalid-openapi")
					}
					doc.Logger.Warn("the OpenAPI document is not valid, scanning it anyway", "error", err)
				}
				doc.Logger.Info("generating values", "seed", doc.Seed())
				credentials, err := internalCmd.ApplyAuthFlags(cmd, client)
				if err != nil {
					return nil, telemetryx.Reason(err, "invalid-auth-flags")
				}
				flagHeaders, cookies, err := cobracurl.BuildRequestHeaders(cmd)
				if err != nil {
					return nil, telemetryx.Reason(err, "error-building-request-headers")
				}
				headers, err := options.TargetHeaders(ctx, flagHeaders)
				if err != nil {
					return nil, telemetryx.Reason(err, "invalid-configuration")
				}
				client = client.WithHeader(headers).WithCookies(cookies)

				identityValues, err := identitySchemeValues(ctx, options.Config, doc, client)
				if err != nil && options.DryRun {
					options.Logger.Warn("identity not planned, its credentials take requests", "error", err)
				} else if err != nil {
					return nil, telemetryx.Reason(err, "invalid-identity")
				}
				values := make(map[string]interface{}, len(identityValues)+len(securitySchemesValueArg))
				for key, value := range identityValues {
					if key == config.AllSchemes {
						if validToken == nil {
							validToken = &value
						}
						continue
					}
					values[key] = &value
				}
				for key, value := range securitySchemesValueArg {
					values[key] = &value
				}
				securitySchemesValues := openapi.NewSecuritySchemeValues(values).WithDefault(validToken).WithCredentials(credentials)

				scanOptions := options.ScanOptions()
				if err := applyIdentities(ctx, options.Config, doc, client, scanOptions); err != nil && options.DryRun {
					options.Logger.Warn("identity not planned, its credentials take requests", "error", err)
				} else if err != nil {
					return nil, telemetryx.Reason(err, "invalid-identity")
				}
				internalCmd.ApplyIdentityFlags(cmd, securitySchemeNames(doc), scanOptions)

				s, err := scenario.NewOpenAPIScan(ctx, harnessx.New(), doc, securitySchemesValues, client, scanOptions)
				if err != nil {
					return nil, telemetryx.Reason(err, "invalid-scenario")
				}
				return []*scan.Scan{s}, nil
			})
		}),
	}

	internalCmd.RegisterClientFlags(scanCmd)
	options = internalCmd.RegisterFlags(scanCmd)
	options.Registry = registry
	internalCmd.AddCallbackFlags(scanCmd)
	internalCmd.AddIdentityFlags(scanCmd)
	internalCmd.AddIntrusiveFlags(scanCmd)
	internalCmd.AddAuthFlags(scanCmd)
	scanCmd.Flags().StringToStringVarP(&securitySchemesValueArg, "security-schemes", "", nil, "Value for each security scheme: a token, an API key, or user:password for HTTP Basic")
	scanCmd.Flags().BoolVar(&tokenStdin, "token-stdin", false, "Read the default security scheme token from stdin")
	scanCmd.Flags().StringVar(&serverUrl, "server-url", "", "Base URL of the API, overriding the servers of the OpenAPI document")
	scanCmd.Flags().IntVar(&serverIndex, "server-index", 0, "Index of the server of the OpenAPI document to scan, from 0")
	scanCmd.Flags().BoolVar(&strictSpec, "strict-spec", false, "Fail when the OpenAPI document is not valid")
	scanCmd.Flags().BoolVar(&includeOptionalParams, "include-optional-params", false, "Also send the optional parameters")
	scanCmd.Flags().Uint64Var(&seed, "seed", 0, "Seed of the generated values, to send the same requests again (random when 0, shown with --verbose)")
	scanCmd.Flags().BoolVar(&allowExternalRefs, "allow-external-refs", false, "Resolve $ref to other files and URLs, for trusted documents")
	scanCmd.Flags().StringVar(&preferMediaType, "prefer-media-type", "", "Request body media type to send when an operation offers it, e.g. application/xml")
	internalCmd.RegisterOperationFlags(scanCmd)
	return scanCmd
}
