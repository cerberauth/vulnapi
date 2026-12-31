package discoverableopenapi

import (
	"context"
	_ "embed"
	"errors"

	"github.com/cerberauth/vulnapi/scan"

	"github.com/cerberauth/harnessx"
	hxcheckdef "github.com/cerberauth/harnessx/checkdef"
	"github.com/cerberauth/vulnapi/findings"
	"github.com/cerberauth/vulnapi/operation"
	"github.com/cerberauth/vulnapi/scan/discover"
)

//go:embed check.yaml
var checkYAML []byte

var Def = findings.Catalog.MustParseCheckDefYAML("discoverable_openapi", checkYAML)

const openapiSeclist = "swagger.txt"

var Check = hxcheckdef.NewCheck(Def, func(ctx context.Context, _ harnessx.Target, store harnessx.ResultStore) (harnessx.Result, error) {
	resources := store.Resources()
	if len(resources) == 0 {
		return harnessx.Result{Skipped: true, SkipReason: "no resources"}, nil
	}
	op, ok := harnessx.ResourceDataAs[*operation.Operation](resources[0])
	if !ok {
		return harnessx.Result{Err: errors.New("discoverable_openapi: resource missing *operation.Operation")}, nil
	}
	securityScheme := op.PrimarySecurityScheme()

	f, err := discover.ScanSecList(ctx, "OpenAPI", openapiSeclist, op, securityScheme)
	if err != nil {
		return harnessx.Result{}, err
	}
	if f == nil {
		return harnessx.Result{}, nil
	}
	f.Operation = op
	return harnessx.Result{Data: f}, nil
})

// Registrations declares the check to the scans.
var Registrations = []scan.Registration{{Check: Check, Targets: scan.KindDiscovery | scan.KindDomain, Aliases: []string{"discover.api", "discover.domain"}}}
