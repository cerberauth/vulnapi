package httpheaderscorsweakoriginmatching

import (
	_ "embed"

	"github.com/cerberauth/proxyaudit/proxy/checks/headers/cors"
	"github.com/cerberauth/vulnapi/findings"
	"github.com/cerberauth/vulnapi/scan"
	proxycors "github.com/cerberauth/vulnapi/scan/misconfiguration/proxy_cors"
)

//go:embed check.yaml
var checkYAML []byte

var Def = findings.Catalog.MustParseCheckDefYAML("http_headers_cors_weak_origin_matching", checkYAML)

var Check = proxycors.NewCheck(Def, cors.CodeWeakSuffixMatch, cors.CodeWeakPrefixMatch)

// Registrations declares the check to the scans.
var Registrations = []scan.Registration{{Check: Check, Targets: scan.KindAPI}}
