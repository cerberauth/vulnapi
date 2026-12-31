// Package objectreplay checks object level authorization (BOLA) by replaying
// the request of an identity with another one.
package objectreplay

import (
	_ "embed"

	"github.com/cerberauth/vulnapi/findings"
	"github.com/cerberauth/vulnapi/scan"
	"github.com/cerberauth/vulnapi/scan/broken_authorization/replay"
)

//go:embed check.yaml
var checkYAML []byte

var Def = findings.Catalog.MustParseCheckDefYAML("object_replay", checkYAML)

var Check = replay.NewCheck(Def, replay.Objects)

// Registrations declares the check to the scans.
var Registrations = []scan.Registration{{Check: Check, Targets: scan.KindAPI}}
