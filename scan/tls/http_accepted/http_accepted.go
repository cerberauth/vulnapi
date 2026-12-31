package httpaccepted

import (
	_ "embed"

	"github.com/cerberauth/vulnapi/findings"

	httpsredirect "github.com/cerberauth/proxyaudit/proxy/checks/tls/https_redirect"
	"github.com/cerberauth/vulnapi/scan"
	tlsfetch "github.com/cerberauth/vulnapi/scan/tls/fetch"
)

//go:embed check.yaml
var checkYAML []byte

var Def = findings.Catalog.MustParseCheckDefYAML("http_accepted", checkYAML)

var Check = tlsfetch.NewCodeCheck(Def, httpsredirect.Check.ID, httpsredirect.CodeNotRedirected, httpsredirect.CodeNotHTTPS)

// Registrations declares the check to the scans.
var Registrations = []scan.Registration{{Check: Check, Targets: scan.KindAPI}}
