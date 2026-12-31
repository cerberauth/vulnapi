package drown

import (
	_ "embed"

	"github.com/cerberauth/vulnapi/findings"

	padrown "github.com/cerberauth/proxyaudit/proxy/checks/tls/drown"
	"github.com/cerberauth/vulnapi/scan"
	tlsfetch "github.com/cerberauth/vulnapi/scan/tls/fetch"
)

//go:embed check.yaml
var checkYAML []byte

var Def = findings.Catalog.MustParseCheckDefYAML("drown", checkYAML)

var Check = tlsfetch.NewCodeCheck(Def, padrown.Check.ID, padrown.CodeDROWN)

// Registrations declares the check to the scans.
var Registrations = []scan.Registration{{Check: Check, Targets: scan.KindAPI}}
