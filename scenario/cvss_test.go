package scenario

import (
	"net/http"
	"strings"
	"testing"

	"github.com/cerberauth/harnessx"
	configexposure "github.com/cerberauth/proxyaudit/proxy/checks/disclosure/config_exposure"
	"github.com/cerberauth/vulnapi/findings"
	"github.com/cerberauth/vulnapi/internal/operation"
	"github.com/cerberauth/vulnapi/scan"
	discoverablegraphql "github.com/cerberauth/vulnapi/scan/discover/discoverable_graphql"
	discoverableopenapi "github.com/cerberauth/vulnapi/scan/discover/discoverable_openapi"
	exposedfiles "github.com/cerberauth/vulnapi/scan/discover/exposed_files"
	exposedmanagementendpoints "github.com/cerberauth/vulnapi/scan/discover/exposed_management_endpoints"
	healthcheck "github.com/cerberauth/vulnapi/scan/discover/healthcheck"
	wellknown "github.com/cerberauth/vulnapi/scan/discover/well-known"
	introspectionenabled "github.com/cerberauth/vulnapi/scan/graphql/introspection_enabled"
	"github.com/cerberauth/vulnapi/seclist"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func allChecks(t *testing.T) map[harnessx.CheckID]harnessx.Check {
	t.Helper()
	op := operation.MustNewOperation(http.MethodGet, "http://localhost:8080/", nil, nil)
	s, err := scan.NewScan(harnessx.New(), operation.Operations{op}, &scan.ScanOptions{})
	require.NoError(t, err)
	checks := WithAllCommonScans(s).Checks()
	for _, c := range []harnessx.Check{
		discoverableopenapi.Check, discoverablegraphql.Check, exposedfiles.Check, wellknown.Check, healthcheck.Check,
		exposedmanagementendpoints.Check,
		introspectionenabled.Check,
	} {
		checks[c.ID] = c
	}
	return checks
}

func TestFindings_CatalogIsValid(t *testing.T) {
	require.NoError(t, findings.Catalog.Validate())
	for _, def := range findings.Catalog.All() {
		assert.NoError(t, def.ValidateCVSS(), def.ID)
	}
}

// TestChecks_InformationalChecksScoreZero guards the checks that must not fail
// a scan at the default threshold, next to the stronger checks that must.
func TestChecks_InformationalChecksScoreZero(t *testing.T) {
	checks := allChecks(t)
	for id, want := range map[harnessx.CheckID]float64{
		"discover.accept_unauthenticated":                             0,
		"discover.exposed_files":                                      0,
		"discover.server_signature":                                   0,
		"misconfiguration.http_cookies_not_http_only":                 0,
		"misconfiguration.http_cookies_not_secure":                    0,
		"misconfiguration.http_cookies_same_site_none":                0,
		"misconfiguration.http_cookies_without_same_site":             0,
		"misconfiguration.http_headers_content_options_missing":       0,
		"misconfiguration.http_headers_cors_missing":                  0,
		"misconfiguration.http_headers_cors_wildcard":                 0,
		"misconfiguration.http_headers_csp_missing":                   0,
		"misconfiguration.http_method_override":                       0,
		"broken_authentication.authentication_bypass":                 9.3,
		"misconfiguration.http_method_override_authentication_bypass": 8.8,
	} {
		if assert.Len(t, checks[id].Findings, 1, id) {
			assert.Equal(t, want, checks[id].Findings[0].CVSSScore, id)
		}
	}
}

func TestChecks_CORSScoresFollowCredentials(t *testing.T) {
	checks := allChecks(t)
	for _, id := range []harnessx.CheckID{
		"misconfiguration.http_headers_cors_origin_reflection",
		"misconfiguration.http_headers_cors_weak_origin_matching",
	} {
		if assert.Len(t, checks[id].Findings, 2, id) {
			assert.Equal(t, 7.1, checks[id].Findings[0].CVSSScore, id)
			assert.Equal(t, 5.3, checks[id].Findings[1].CVSSScore, id)
		}
	}
}

func TestChecks_ReportADefinedFinding(t *testing.T) {
	for id, c := range allChecks(t) {
		assert.NotEmpty(t, c.Findings, id)
	}
}

// TestChecks_CostCoversSecList keeps --budget a real cap: a check probing a
// list must declare one request per path, under the host root and the base
// path.
func TestChecks_CostCoversSecList(t *testing.T) {
	for file, c := range map[string]harnessx.Check{
		"exposed-paths.txt": exposedfiles.Check,
		"graphql.txt":       discoverablegraphql.Check,
		"swagger.txt":       discoverableopenapi.Check,
		"healthcheck.txt":   healthcheck.Check,
		"well-known.txt":    wellknown.Check,
	} {
		list, err := seclist.NewSecListFromEmbeddedFile(file, file)
		require.NoError(t, err)
		paths := map[string]bool{}
		for _, item := range list.Items {
			paths["/"+strings.TrimPrefix(item, "/")] = true
		}
		if c.ID == exposedfiles.Check.ID {
			for _, signature := range configexposure.Signatures {
				paths[signature.Path] = true
			}
		}
		assert.GreaterOrEqual(t, c.Cost.Requests, 2*len(paths), c.ID)
	}
}
