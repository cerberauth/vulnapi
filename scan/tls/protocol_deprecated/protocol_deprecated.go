package protocoldeprecated

import (
	_ "embed"

	"github.com/cerberauth/vulnapi/findings"

	protocolversion "github.com/cerberauth/proxyaudit/proxy/checks/tls/protocol_version"
	"github.com/cerberauth/vulnapi/scan"
	tlsfetch "github.com/cerberauth/vulnapi/scan/tls/fetch"
)

//go:embed check.yaml
var checkYAML []byte

var Def = findings.Catalog.MustParseCheckDefYAML("protocol_deprecated", checkYAML)

var Check = tlsfetch.NewCodeCheck(Def, protocolversion.Check.ID, protocolversion.CodeLegacyEnabled)

// Registrations declares the check to the scans.
var Registrations = []scan.Registration{{Check: Check, Targets: scan.KindAPI}}
