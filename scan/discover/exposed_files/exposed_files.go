package exposedfiles

import (
	"context"
	_ "embed"
	"errors"
	"slices"

	"github.com/cerberauth/proxyaudit/proxy/probebase"

	"github.com/cerberauth/vulnapi/scan"

	"github.com/cerberauth/harnessx"
	hxcheckdef "github.com/cerberauth/harnessx/checkdef"
	configexposure "github.com/cerberauth/proxyaudit/proxy/checks/disclosure/config_exposure"
	"github.com/cerberauth/vulnapi/findings"
	"github.com/cerberauth/vulnapi/operation"
	"github.com/cerberauth/vulnapi/scan/discover"
)

//go:embed check.yaml
var checkYAML []byte

var Def = findings.Catalog.MustParseCheckDefYAML("exposed_files", checkYAML)

const discoverableFilesSeclist = "exposed-paths.txt"

// confirmed returns signatures recognising the content of a configuration file,
// unlike the path list, whose matches only show a file is served.
func confirmed(signatures []probebase.PathSignature) []probebase.PathSignature {
	out := slices.Clone(signatures)
	for i := range out {
		out[i].Confidence = harnessx.ConfidenceConfirmed
	}
	return out
}

var Check = hxcheckdef.NewCheck(Def, func(ctx context.Context, _ harnessx.Target, store harnessx.ResultStore) (harnessx.Result, error) {
	resources := store.Resources()
	if len(resources) == 0 {
		return harnessx.Result{Skipped: true, SkipReason: "no resources"}, nil
	}
	op, ok := harnessx.ResourceDataAs[*operation.Operation](resources[0])
	if !ok {
		return harnessx.Result{Err: errors.New("exposed_files: resource missing *operation.Operation")}, nil
	}
	securityScheme := op.PrimarySecurityScheme()

	f, err := discover.ScanSecList(ctx, "Exposed Files", discoverableFilesSeclist, op, securityScheme, confirmed(configexposure.Signatures)...)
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
var Registrations = []scan.Registration{{Check: Check, Targets: scan.KindDiscovery, Aliases: []string{"discover.api"}}}
