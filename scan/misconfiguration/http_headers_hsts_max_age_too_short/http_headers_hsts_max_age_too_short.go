package httpheadershstsmaxagetooshort

import (
	_ "embed"

	"github.com/cerberauth/proxyaudit/proxy/checks/tls/hsts"
	"github.com/cerberauth/vulnapi/findings"
	"github.com/cerberauth/vulnapi/scan"
	httpheadersfetch "github.com/cerberauth/vulnapi/scan/misconfiguration/http_headers_fetch"
	proxyheaders "github.com/cerberauth/vulnapi/scan/misconfiguration/proxy_headers"
)

//go:embed check.yaml
var checkYAML []byte

var Def = findings.Catalog.MustParseCheckDefYAML("http_headers_hsts_max_age_too_short", checkYAML)

var Check = proxyheaders.NewCheck(Def, hsts.Check.ID, httpheadersfetch.HSTSHTTPHeader, hsts.CodeMaxAgeTooLow)

// Registrations declares the check to the scans.
var Registrations = []scan.Registration{{Check: Check, Targets: scan.KindAPI}}
