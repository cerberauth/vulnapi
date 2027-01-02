package cmd

import (
	"bytes"
	"flag"
	"os"
	"slices"
	"testing"

	"github.com/cerberauth/vulnapi/scan/checks"
	"github.com/cerberauth/vulnapi/scenario"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

var update = flag.Bool("update", false, "update the golden files")

func TestChecksJSON(t *testing.T) {
	var out bytes.Buffer
	cmd := newChecksCmd(checks.NewRegistry())
	cmd.SetOut(&out)
	cmd.SetArgs([]string{"--format", "json"})
	require.NoError(t, cmd.Execute())

	const golden = "testdata/checks.json"
	if *update {
		require.NoError(t, os.WriteFile(golden, out.Bytes(), 0o600))
	}
	expected, err := os.ReadFile(golden)
	require.NoError(t, err)
	assert.JSONEq(t, string(expected), out.String(), "run go test ./cmd -update")
}

// every ID once documented keeps selecting the checks it named
func TestFormerCheckIDsSelectCurrentChecks(t *testing.T) {
	registry := checks.NewRegistry()
	entries, err := checkEntries(checks.NewRegistry())
	require.NoError(t, err)
	cookies := []string{
		"misconfiguration.http_cookies_not_http_only",
		"misconfiguration.http_cookies_not_secure",
		"misconfiguration.http_cookies_same_site_none",
		"misconfiguration.http_cookies_without_expires",
		"misconfiguration.http_cookies_without_same_site",
	}
	tests := map[string][]string{
		"generic.accept_unauthenticated_operation": {"broken_authentication.authentication_bypass"},
		"discover.well-known":                      {"discover.well_known"},
		"discover.well_known_paths":                {"discover.well_known"},
		"discover.domain":                          {"discover.discoverable_openapi", "discover.graphql", "discover.server_signature"},
		"discover.api": {
			"discover.accept_unauthenticated", "discover.discoverable_openapi", "discover.exposed_files", "discover.exposed_management_endpoints",
			"discover.graphql", "discover.healthcheck", "discover.server_signature", "discover.well_known",
		},
		"jwt.not_verified":                      {"jwt.no_verification"},
		"jwt.kid_injection":                     {"jwt.kid_path_traversal", "jwt.kid_sql_injection"},
		"misconfiguration.http_cookies":         cookies,
		"misconfiguration.http_method_override": {"misconfiguration.http_method_override", "misconfiguration.http_method_override_authentication_bypass"},
	}
	for _, id := range cookies {
		tests["security_"+id] = []string{id}
	}

	for old, expected := range tests {
		var selected []string
		for _, entry := range entries {
			if registry.Matches(old, entry.ID) {
				selected = append(selected, entry.ID)
			}
		}
		slices.Sort(selected)
		assert.Equal(t, expected, selected, old)
	}
}

func TestEveryCheckAndFindingIsDescribed(t *testing.T) {
	engine, err := scenario.NewCatalogEngine(checks.NewRegistry())
	require.NoError(t, err)

	for _, check := range engine.Checks() {
		if check.Internal {
			continue
		}
		assert.NotEmpty(t, check.Name, "name of %s", check.ID)
		assert.NotEmpty(t, check.Description, "description of %s", check.ID)
		for _, f := range check.Findings {
			assert.NotEmpty(t, f.Name, "name of finding %s", f.ID)
			assert.NotEmpty(t, f.Description, "description of finding %s", f.ID)
			assert.NotEmpty(t, f.Link, "link of finding %s", f.ID)
			assert.NotEmpty(t, f.CWEID, "CWE of finding %s", f.ID)
			assert.NotEmpty(t, f.OWASP, "OWASP of finding %s", f.ID)
		}
	}
}

func TestChecksTableShowsConfidence(t *testing.T) {
	var out bytes.Buffer
	cmd := newChecksCmd(checks.NewRegistry())
	cmd.SetOut(&out)
	cmd.SetArgs(nil)
	require.NoError(t, cmd.Execute())

	assert.Regexp(t, `ID\s+NAME\s+SEVERITY\s+CVSS\s+CONFIDENCE`, out.String())
	assert.Regexp(t, `broken_authorization\.object_replay\s.*\stentative\s`, out.String())
}
