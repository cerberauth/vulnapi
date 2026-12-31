package certificateuntrusted

import (
	_ "embed"

	"github.com/cerberauth/vulnapi/findings"

	"github.com/cerberauth/proxyaudit/proxy/checks/tls/certificate"
	"github.com/cerberauth/vulnapi/scan"
	tlsfetch "github.com/cerberauth/vulnapi/scan/tls/fetch"
)

//go:embed check.yaml
var checkYAML []byte

var Def = findings.Catalog.MustParseCheckDefYAML("certificate_untrusted", checkYAML)

var Check = tlsfetch.NewCodeCheck(Def, certificate.Check.ID, certificate.CodeSelfSigned, certificate.CodeUntrustedChain)

// Registrations declares the check to the scans.
var Registrations = []scan.Registration{{Check: Check, Targets: scan.KindAPI}}
