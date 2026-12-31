package exposedmanagementendpoints

import (
	"context"
	_ "embed"
	"errors"
	"strings"

	"github.com/cerberauth/vulnapi/scan"

	"github.com/cerberauth/harnessx"
	hxcheckdef "github.com/cerberauth/harnessx/checkdef"
	exposedmanagement "github.com/cerberauth/proxyaudit/proxy/checks/disclosure/exposed_management"
	"github.com/cerberauth/vulnapi/auth"
	"github.com/cerberauth/vulnapi/finding"
	"github.com/cerberauth/vulnapi/findings"
	"github.com/cerberauth/vulnapi/internal/checkutil"
	"github.com/cerberauth/vulnapi/scan/discover"
)

//go:embed check.yaml
var checkYAML []byte

var Def = findings.Catalog.MustParseCheckDefYAML("exposed_management_endpoints", checkYAML)

var Check = hxcheckdef.NewCheck(Def, func(ctx context.Context, _ harnessx.Target, store harnessx.ResultStore) (harnessx.Result, error) {
	resources := store.Resources()
	if len(resources) == 0 {
		return harnessx.Result{Skipped: true, SkipReason: "no resources"}, nil
	}
	op, ok := checkutil.Operation(resources[0])
	if !ok {
		return harnessx.Result{Err: errors.New("exposed_management_endpoints: resource missing *operation.Operation")}, nil
	}

	// an endpoint answering only to the scan's credentials is not exposed
	anonymous := auth.MustNewNoAuthSecurityScheme()
	observations, err := discover.Probe(ctx, exposedmanagement.Signatures, op, anonymous)
	if err != nil {
		return harnessx.Result{}, err
	}

	// one finding per type: what returns data, what only lists what exists
	var reported []*finding.Finding
	paths := map[harnessx.FindingID][]string{}
	byFinding := map[harnessx.FindingID][]harnessx.Observation{}
	for _, observation := range observations {
		id := observation.FindingID
		byFinding[id] = append(byFinding[id], observation)
		if len(paths[id]) == 0 {
			attempt, err := discover.Attempt(ctx, op, anonymous, observation.Metadata["path"])
			if err != nil {
				return harnessx.Result{}, err
			}
			reported = append(reported, &finding.Finding{FindingID: id, Operation: op, Attempt: attempt})
		}
		paths[id] = append(paths[id], discover.URL(op, observation.Metadata["path"]))
	}
	if len(reported) == 0 {
		return harnessx.Result{}, nil
	}
	for _, f := range reported {
		f.Parameter = paths[f.FindingID][0]
		f.Confidence = finding.ConfidenceOf(byFinding[f.FindingID], Def.Confidence)
		f.Extra = map[string]string{"discovered_urls": strings.Join(paths[f.FindingID], ", ")}
	}
	return harnessx.Result{Data: reported}, nil
})

// Registrations declares the check to the scans.
var Registrations = []scan.Registration{{Check: Check, Targets: scan.KindDiscovery, Aliases: []string{"discover.api"}}}
