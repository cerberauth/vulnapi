// Package xpath checks whether a value changes an XPath expression.
package xpath

import (
	_ "embed"

	"github.com/cerberauth/vulnapi/findings"
	"github.com/cerberauth/vulnapi/openapi"
	"github.com/cerberauth/vulnapi/scan"
	"github.com/cerberauth/vulnapi/scan/injection"
)

//go:embed check.yaml
var checkYAML []byte

var Def = findings.Catalog.MustParseCheckDefYAML("xpath", checkYAML)

var signatures = injection.MustLoadSignatures("injection-xpath-errors.txt")

var Check = injection.NewCheck(Def, injection.Technique{
	Locations: []openapi.Location{openapi.PathLocation, openapi.QueryLocation, openapi.BodyLocation},
	Probe:     injection.SignatureProbe(signatures, "'", "\""),
})

// Registrations declares the check to the scans.
var Registrations = []scan.Registration{{Check: Check, Targets: scan.KindAPI}}
