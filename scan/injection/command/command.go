// Package command checks whether a value is run by a shell.
package command

import (
	_ "embed"

	"github.com/cerberauth/vulnapi/findings"
	"github.com/cerberauth/vulnapi/openapi"
	"github.com/cerberauth/vulnapi/scan"
	"github.com/cerberauth/vulnapi/scan/injection"
)

//go:embed check.yaml
var checkYAML []byte

var Def = findings.Catalog.MustParseCheckDefYAML("command", checkYAML)

var signatures = injection.MustLoadSignatures("injection-command-output.txt")

var Check = injection.NewCheck(Def, injection.Technique{
	Locations: []openapi.Location{openapi.PathLocation, openapi.QueryLocation, openapi.HeaderLocation, openapi.BodyLocation},
	Probe:     injection.SignatureProbe(signatures, ";id", "|id", "$(id)"),
})

// Registrations declares the check to the scans.
var Registrations = []scan.Registration{{Check: Check, Targets: scan.KindAPI}}
