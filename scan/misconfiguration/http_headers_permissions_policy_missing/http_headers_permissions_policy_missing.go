package httpheaderspermissionspolicymissing

import (
	_ "embed"

	permissionspolicy "github.com/cerberauth/proxyaudit/proxy/checks/headers/permissions_policy"
	"github.com/cerberauth/vulnapi/findings"
	httpheadersfetch "github.com/cerberauth/vulnapi/scan/misconfiguration/http_headers_fetch"
	proxyheaders "github.com/cerberauth/vulnapi/scan/misconfiguration/proxy_headers"
)

//go:embed check.yaml
var checkYAML []byte

var Def = findings.Catalog.MustParseCheckDefYAML("http_headers_permissions_policy_missing", checkYAML)

var Check = proxyheaders.NewCheck(Def, permissionspolicy.Check.ID, httpheadersfetch.PermissionsPolicyHTTPHeader, permissionspolicy.CodeMissing)
