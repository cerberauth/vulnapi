package acceptunauthenticated

import (
	"context"
	_ "embed"
	"errors"

	"github.com/cerberauth/vulnapi/scan"

	"github.com/cerberauth/harnessx"
	hxcheckdef "github.com/cerberauth/harnessx/checkdef"
	"github.com/cerberauth/vulnapi/finding"
	"github.com/cerberauth/vulnapi/findings"
	"github.com/cerberauth/vulnapi/operation"
)

//go:embed check.yaml
var checkYAML []byte

var Def = findings.Catalog.MustParseCheckDefYAML("accept_unauthenticated", checkYAML)

var Check = hxcheckdef.NewResourceCheck(Def, func(ctx context.Context, _ harnessx.Target, resource harnessx.Resource, _ harnessx.ResultStore) (harnessx.Result, error) {
	op, ok := harnessx.ResourceDataAs[*operation.Operation](resource)
	if !ok {
		return harnessx.Result{Err: errors.New("accept_unauthenticated: resource missing *operation.Operation")}, nil
	}
	if !op.AcceptsUnauthenticated() {
		return harnessx.Result{}, nil
	}
	return harnessx.Result{Data: &finding.Finding{}}, nil
})

// Registrations declares the check to the scans.
var Registrations = []scan.Registration{{Check: Check, Targets: scan.KindAPI, Aliases: []string{"discover.api"}}}
