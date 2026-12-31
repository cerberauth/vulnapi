package heartbleed

import (
	_ "embed"

	"github.com/cerberauth/vulnapi/findings"

	paheartbleed "github.com/cerberauth/proxyaudit/proxy/checks/tls/heartbleed"
	"github.com/cerberauth/vulnapi/scan"
	tlsfetch "github.com/cerberauth/vulnapi/scan/tls/fetch"
)

//go:embed check.yaml
var checkYAML []byte

var Def = findings.Catalog.MustParseCheckDefYAML("heartbleed", checkYAML)

var Check = tlsfetch.NewCodeCheck(Def, paheartbleed.Check.ID, paheartbleed.CodeHeartbleed)

// Registrations declares the check to the scans.
var Registrations = []scan.Registration{{Check: Check, Targets: scan.KindAPI}}
