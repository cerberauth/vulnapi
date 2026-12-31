package httpheaderscspunsafeinline

import (
	_ "embed"

	"github.com/cerberauth/proxyaudit/proxy/checks/headers/csp"
	"github.com/cerberauth/vulnapi/findings"
	"github.com/cerberauth/vulnapi/scan"
	httpheadersfetch "github.com/cerberauth/vulnapi/scan/misconfiguration/http_headers_fetch"
	proxyheaders "github.com/cerberauth/vulnapi/scan/misconfiguration/proxy_headers"
)

//go:embed check.yaml
var checkYAML []byte

var Def = findings.Catalog.MustParseCheckDefYAML("http_headers_csp_unsafe_inline", checkYAML)

var Check = proxyheaders.NewCheck(Def, csp.Check.ID, httpheadersfetch.CSPHTTPHeader, csp.CodeUnsafeInline)

// Registrations declares the check to the scans.
var Registrations = []scan.Registration{{Check: Check, Targets: scan.KindAPI}}
