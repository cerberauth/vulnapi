package cipherweak

import (
	_ "embed"

	"github.com/cerberauth/vulnapi/findings"

	cipherstrength "github.com/cerberauth/proxyaudit/proxy/checks/tls/cipher_strength"
	"github.com/cerberauth/vulnapi/scan"
	tlsfetch "github.com/cerberauth/vulnapi/scan/tls/fetch"
)

//go:embed check.yaml
var checkYAML []byte

var Def = findings.Catalog.MustParseCheckDefYAML("cipher_weak", checkYAML)

var Check = tlsfetch.NewCodeCheck(Def, cipherstrength.Check.ID, cipherstrength.CodeRC4, cipherstrength.CodeTripleDES, cipherstrength.CodeNULL, cipherstrength.CodeWeakSuite)

// Registrations declares the check to the scans.
var Registrations = []scan.Registration{{Check: Check, Targets: scan.KindAPI}}
