package scenario

import (
	"fmt"
	"net/http"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/cerberauth/harnessx"
	"github.com/cerberauth/vulnapi/findings"
	"github.com/cerberauth/vulnapi/internal/operation"
	"github.com/cerberauth/vulnapi/scan"
	discoverablegraphql "github.com/cerberauth/vulnapi/scan/discover/discoverable_graphql"
	discoverableopenapi "github.com/cerberauth/vulnapi/scan/discover/discoverable_openapi"
	exposedfiles "github.com/cerberauth/vulnapi/scan/discover/exposed_files"
	healthcheck "github.com/cerberauth/vulnapi/scan/discover/healthcheck"
	wellknown "github.com/cerberauth/vulnapi/scan/discover/well-known"
	introspectionenabled "github.com/cerberauth/vulnapi/scan/graphql/introspection_enabled"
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

func checkScore(c harnessx.Check) float64 {
	highest := 0.0
	for _, f := range c.Findings {
		highest = max(highest, f.CVSSScore)
	}
	return highest
}

var scanIDRowRe = regexp.MustCompile("^\\| `([^`]+)` \\|")

func expectedCVSSCell(checks map[harnessx.CheckID]harnessx.Check, scanID string) (string, bool) {
	var scores []float64
	for id, c := range checks {
		if string(id) == scanID || strings.HasPrefix(string(id), scanID+"_") || slices.Contains(scan.LegacyCheckIDAliases(string(id)), scanID) {
			scores = append(scores, checkScore(c))
		}
	}
	if len(scores) == 0 {
		return "", false
	}
	lo, hi := slices.Min(scores), slices.Max(scores)
	if lo == hi {
		return fmt.Sprintf("%.1f", lo), true
	}
	return fmt.Sprintf("%.1f–%.1f", lo, hi), true
}

func TestScanIDsDocs_CVSSColumnMatchesFindings(t *testing.T) {
	checks := allChecks(t)
	for _, lang := range []string{"en", "fr"} {
		path := "../docs/" + lang + "/reference/scan-ids.mdx"
		content, err := os.ReadFile(path)
		require.NoError(t, err)
		cvssColumn := -1
		for _, line := range strings.Split(string(content), "\n") {
			cells := strings.Split(strings.Trim(line, "|"), "|")
			if !strings.HasPrefix(line, "|") {
				cvssColumn = -1
				continue
			}
			if cvssColumn == -1 {
				cvssColumn = slices.IndexFunc(cells, func(c string) bool { return strings.TrimSpace(c) == "CVSS" })
				if cvssColumn == -1 {
					cvssColumn = -2
				}
				continue
			}
			m := scanIDRowRe.FindStringSubmatch(line)
			if cvssColumn < 0 || m == nil {
				continue
			}
			want, ok := expectedCVSSCell(checks, m[1])
			if assert.True(t, ok, "%s: no check definition for %s", path, m[1]) {
				assert.Equal(t, want, strings.TrimSpace(cells[cvssColumn]), "%s: %s", path, m[1])
			}
		}
	}
}
