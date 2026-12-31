package httpdirectorylisting

import (
	"context"
	_ "embed"
	"errors"
	"net/http"
	"strings"

	"github.com/cerberauth/harnessx"
	hxcheckdef "github.com/cerberauth/harnessx/checkdef"
	directorylisting "github.com/cerberauth/proxyaudit/proxy/checks/disclosure/directory_listing"
	"github.com/cerberauth/vulnapi/finding"
	"github.com/cerberauth/vulnapi/findings"
	"github.com/cerberauth/vulnapi/internal/checkutil"
	"github.com/cerberauth/vulnapi/scan"
	"github.com/cerberauth/vulnapi/scan/internal/proxypack"
)

//go:embed check.yaml
var checkYAML []byte

var Def = findings.Catalog.MustParseCheckDefYAML("http_directory_listing", checkYAML)

var Check = hxcheckdef.NewCheck(Def, func(ctx context.Context, target harnessx.Target, store harnessx.ResultStore) (harnessx.Result, error) {
	resources := store.Resources()
	if len(resources) == 0 {
		return harnessx.Result{Skipped: true, SkipReason: "no resources"}, nil
	}
	op, ok := checkutil.Operation(resources[0])
	if !ok {
		return harnessx.Result{Err: errors.New("http_directory_listing: resource missing *operation.Operation")}, nil
	}

	// directories are read, whatever the method of the operation
	read, err := op.Clone()
	if err != nil {
		return harnessx.Result{}, err
	}
	read.Method, read.Body = http.MethodGet, nil
	sctx, err := proxypack.ScanContext(ctx, target, &harnessx.Resource{Data: read})
	if err != nil {
		return harnessx.Result{}, err
	}

	result, err := directorylisting.Check.Run(ctx, harnessx.Target{URL: read.URL.String(), Data: sctx}, store)
	if err != nil || result.Err != nil {
		return harnessx.Result{Err: errors.Join(err, result.Err)}, nil
	}
	if len(result.Observations) == 0 {
		return harnessx.Result{}, nil
	}

	paths := make([]string, len(result.Observations))
	for i, observation := range result.Observations {
		paths[i] = observation.Metadata["path"]
	}
	return harnessx.Result{Data: &finding.Finding{
		Operation:  op,
		Parameter:  paths[0],
		Exchange:   result.Observations[0].Exchange,
		Confidence: finding.ConfidenceOf(result.Observations, Def.Confidence),
		Extra:      map[string]string{"paths": strings.Join(paths, ", ")},
	}}, nil
})

// Registrations declares the check to the scans.
var Registrations = []scan.Registration{{Check: Check, Targets: scan.KindAPI}}
