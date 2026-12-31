// Package functionreplay checks function level authorization (BFLA) by
// replaying the request of a privileged identity with another one.
package functionreplay

import (
	_ "embed"

	"github.com/cerberauth/vulnapi/findings"
	"github.com/cerberauth/vulnapi/scan"
	"github.com/cerberauth/vulnapi/scan/broken_authorization/replay"
)

//go:embed check.yaml
var checkYAML []byte

var Def = findings.Catalog.MustParseCheckDefYAML("function_replay", checkYAML)

var Check = replay.NewCheck(Def, replay.Functions)

// Registrations declares the check to the scans.
var Registrations = []scan.Registration{{Check: Check, Targets: scan.KindAPI}}
