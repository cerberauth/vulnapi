package httpheadersversiondisclosure

import (
	"context"
	_ "embed"
	"errors"
	"strings"

	"github.com/cerberauth/harnessx"
	hxcheckdef "github.com/cerberauth/harnessx/checkdef"
	serverbanner "github.com/cerberauth/proxyaudit/proxy/checks/headers/server_banner"
	"github.com/cerberauth/proxyaudit/proxy/probebase"
	"github.com/cerberauth/vulnapi/finding"
	"github.com/cerberauth/vulnapi/findings"
	"github.com/cerberauth/vulnapi/internal/checkutil"
	"github.com/cerberauth/vulnapi/scan"
	httpheadersfetch "github.com/cerberauth/vulnapi/scan/misconfiguration/http_headers_fetch"
)

//go:embed check.yaml
var checkYAML []byte

var Def = findings.Catalog.MustParseCheckDefYAML("http_headers_version_disclosure", checkYAML)

var Check = hxcheckdef.NewResourceCheck(Def, func(ctx context.Context, target harnessx.Target, resource harnessx.Resource, store harnessx.ResultStore) (harnessx.Result, error) {
	data, ok := checkutil.Dependency[*httpheadersfetch.FetchResult](store, httpheadersfetch.Check.ID, resource.ID)
	if !ok || data.Attempt == nil {
		return harnessx.Result{Err: errors.New("http_headers_version_disclosure: missing fetch result dependency")}, nil
	}

	// proxyaudit reads the response already obtained, so nothing is sent
	response := harnessx.NewStaticResultStore(harnessx.ResultData(probebase.HTTPFetchCheckID, &probebase.FetchResult{
		StatusCode: data.Attempt.Response.GetStatusCode(),
		Header:     data.Attempt.Response.GetHeader(),
	}))
	result, err := serverbanner.Check.Run(ctx, target, response)
	if err != nil || result.Err != nil {
		return harnessx.Result{Err: errors.Join(err, result.Err)}, nil
	}

	var headers, evidence []string
	var disclosed []harnessx.Observation
	for _, observation := range result.Observations {
		if observation.Metadata[probebase.MetadataCode] == serverbanner.CodeVersionDisclosed {
			headers = append(headers, observation.Metadata["header"])
			evidence = append(evidence, observation.Evidence)
			disclosed = append(disclosed, observation)
		}
	}
	if len(headers) == 0 {
		return harnessx.Result{}, nil
	}
	return harnessx.Result{Data: &finding.Finding{
		Parameter:  strings.Join(headers, ", "),
		Attempt:    data.Attempt,
		Extra:      map[string]string{"evidence": strings.Join(evidence, "; ")},
		Confidence: finding.ConfidenceOf(disclosed, Def.Confidence),
	}}, nil
})

// Registrations declares the check to the scans.
var Registrations = []scan.Registration{{Check: Check, Targets: scan.KindAPI}}
