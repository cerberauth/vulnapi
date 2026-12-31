package httpheaderscorsmissing

import (
	_ "embed"

	"github.com/cerberauth/proxyaudit/proxy/checks/headers/cors"
	"github.com/cerberauth/vulnapi/findings"
	"github.com/cerberauth/vulnapi/scan"
	proxycors "github.com/cerberauth/vulnapi/scan/misconfiguration/proxy_cors"
)

//go:embed check.yaml
var checkYAML []byte

var Def = findings.Catalog.MustParseCheckDefYAML("http_headers_cors_missing", checkYAML)

var Check = proxycors.NewCheck(Def, cors.CodeMissing)

// Registrations declares the check to the scans.
var Registrations = []scan.Registration{{Check: Check, Targets: scan.KindAPI}}
