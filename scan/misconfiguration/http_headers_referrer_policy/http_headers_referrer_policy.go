package httpheadersreferrerpolicy

import (
	_ "embed"

	referrerpolicy "github.com/cerberauth/proxyaudit/proxy/checks/headers/referrer_policy"
	"github.com/cerberauth/vulnapi/findings"
	httpheadersfetch "github.com/cerberauth/vulnapi/scan/misconfiguration/http_headers_fetch"
	proxyheaders "github.com/cerberauth/vulnapi/scan/misconfiguration/proxy_headers"
)

//go:embed check.yaml
var checkYAML []byte

var Def = findings.Catalog.MustParseCheckDefYAML("http_headers_referrer_policy", checkYAML)

var Check = proxyheaders.NewCheck(Def, referrerpolicy.Check.ID, httpheadersfetch.ReferrerPolicyHTTPHeader, referrerpolicy.CodeMissing, referrerpolicy.CodeUnsafe)
