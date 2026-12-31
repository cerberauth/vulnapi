package forwardsecrecymissing

import (
	_ "embed"

	"github.com/cerberauth/vulnapi/findings"

	cipherstrength "github.com/cerberauth/proxyaudit/proxy/checks/tls/cipher_strength"
	"github.com/cerberauth/vulnapi/scan"
	tlsfetch "github.com/cerberauth/vulnapi/scan/tls/fetch"
)

//go:embed check.yaml
var checkYAML []byte

var Def = findings.Catalog.MustParseCheckDefYAML("forward_secrecy_missing", checkYAML)

var Check = tlsfetch.NewCodeCheck(Def, cipherstrength.Check.ID, cipherstrength.CodeNoForwardSecrecy, cipherstrength.CodeWeakDH)

// Registrations declares the check to the scans.
var Registrations = []scan.Registration{{Check: Check, Targets: scan.KindAPI}}
