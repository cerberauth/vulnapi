package scenario

import (
	"net/http"
	"testing"

	"github.com/cerberauth/harnessx"
	"github.com/cerberauth/harnessx/checkdef"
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

func allCheckDefs(t *testing.T) map[harnessx.CheckID]checkdef.CheckDef {
	t.Helper()
	op := operation.MustNewOperation(http.MethodGet, "http://localhost:8080/", nil, nil)
	s, err := scan.NewScan(harnessx.New(), operation.Operations{op}, &scan.ScanOptions{})
	require.NoError(t, err)
	defs := WithAllCommonScans(s).CheckDefs()
	for _, def := range []checkdef.CheckDef{
		discoverableopenapi.Def, discoverablegraphql.Def, exposedfiles.Def, wellknown.Def, healthcheck.Def,
		introspectionenabled.Def,
	} {
		defs[harnessx.CheckID(def.ID)] = def
	}
	return defs
}

func TestCheckDefs_CVSSScoresMatchVectors(t *testing.T) {
	defs := allCheckDefs(t)
	require.NotEmpty(t, defs)
	for id, def := range defs {
		assert.NoError(t, def.ValidateCVSS(), id)
	}
}
