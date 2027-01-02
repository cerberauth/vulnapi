// Package proxyheaders runs proxyaudit's response header checks on the
// response http_headers_fetch already holds, and adapts what they observe to
// vulnapi checks.
package proxyheaders

import (
	"context"
	"errors"
	"slices"
	"strings"

	"github.com/cerberauth/harnessx"
	hxcheckdef "github.com/cerberauth/harnessx/checkdef"
	"github.com/cerberauth/harnessx/embed"
	"github.com/cerberauth/proxyaudit/proxy/checks/headers/csp"
	permissionspolicy "github.com/cerberauth/proxyaudit/proxy/checks/headers/permissions_policy"
	referrerpolicy "github.com/cerberauth/proxyaudit/proxy/checks/headers/referrer_policy"
	"github.com/cerberauth/proxyaudit/proxy/checks/tls/hsts"
	"github.com/cerberauth/proxyaudit/proxy/probebase"
	"github.com/cerberauth/vulnapi/finding"
	"github.com/cerberauth/vulnapi/internal/checkutil"
	"github.com/cerberauth/vulnapi/scan"
	httpheadersfetch "github.com/cerberauth/vulnapi/scan/misconfiguration/http_headers_fetch"
)

// fetchCheck stands in for proxyaudit's shared fetch, so that the embedded
// checks send no request of their own.
var fetchCheck = harnessx.Check{
	ID:        probebase.HTTPFetchCheckID,
	Name:      "HTTP Fetch",
	Internal:  true,
	Scope:     harnessx.ScopePerResource,
	DependsOn: []harnessx.CheckID{httpheadersfetch.HTTPHeadersFetchScanID},
	RunResource: func(_ context.Context, _ harnessx.Target, resource harnessx.Resource, store harnessx.ResultStore) (harnessx.Result, error) {
		data, ok := checkutil.Dependency[*httpheadersfetch.FetchResult](store, httpheadersfetch.HTTPHeadersFetchScanID, resource.ID)
		if !ok || data.Attempt == nil || data.Attempt.Response == nil {
			return harnessx.Result{Skipped: true, SkipReason: "no response to inspect"}, nil
		}
		response := data.Attempt.Response
		return harnessx.DataResult(&probebase.FetchResult{
			StatusCode: response.GetStatusCode(),
			Header:     response.GetHeader(),
		}), nil
	},
}

var checks = func() []harnessx.Check {
	pack := embed.MustChecks(
		[]harnessx.Check{csp.Check, hsts.Check, permissionspolicy.Check, referrerpolicy.Check},
		embed.Options{Scope: harnessx.ScopePerResource},
	)
	for i := range pack {
		pack[i] = silence(pack[i])
	}
	return append([]harnessx.Check{fetchCheck}, pack...)
}()

// silence makes check internal and unties its observations from proxyaudit's
// findings: the vulnapi checks adapting it are the ones reporting.
func silence(check harnessx.Check) harnessx.Check {
	run := check.RunResource
	check.RunResource = func(ctx context.Context, target harnessx.Target, resource harnessx.Resource, store harnessx.ResultStore) (harnessx.Result, error) {
		result, err := run(ctx, target, resource, store)
		result.Observations = slices.Clone(result.Observations)
		for i := range result.Observations {
			result.Observations[i].FindingID = ""
		}
		return result, err
	}
	check.Internal = true
	check.Findings = nil
	return check
}

// Checks returns the internal checks the header adapters depend on.
func Checks() []harnessx.Check {
	return slices.Clone(checks)
}

// Registrations declares the internal checks the adapters depend on.
var Registrations = func() []scan.Registration {
	var registrations []scan.Registration
	for _, check := range checks {
		registrations = append(registrations, scan.Registration{Check: check, Targets: scan.KindAPI})
	}
	return registrations
}()

// NewCheck reports, for header, what the proxyaudit check source observed
// with one of codes.
func NewCheck(def hxcheckdef.CheckDef, source harnessx.CheckID, header string, codes ...string) harnessx.Check {
	return hxcheckdef.NewResourceCheck(def, func(_ context.Context, _ harnessx.Target, resource harnessx.Resource, store harnessx.ResultStore) (harnessx.Result, error) {
		observed, ok := store.GetForResource(source, resource.ID)
		if !ok {
			return harnessx.Result{Err: errors.New(def.ID + ": missing " + string(source) + " result")}, nil
		}
		if observed.Err != nil {
			return harnessx.Result{Err: observed.Err}, nil
		}
		if observed.Skipped {
			return harnessx.Result{Skipped: true, SkipReason: observed.SkipReason}, nil
		}

		var evidence []string
		var reported []harnessx.Observation
		informational := true
		for _, observation := range observed.Observations {
			if !slices.Contains(codes, observation.Metadata[probebase.MetadataCode]) {
				continue
			}
			evidence = append(evidence, observation.Evidence)
			reported = append(reported, observation)
			informational = informational && observation.Informational
		}
		if len(evidence) == 0 {
			return harnessx.Result{}, nil
		}

		data, ok := checkutil.Dependency[*httpheadersfetch.FetchResult](store, httpheadersfetch.HTTPHeadersFetchScanID, resource.ID)
		if !ok || data.Attempt == nil {
			return harnessx.Result{Err: errors.New(def.ID + ": missing fetch result dependency")}, nil
		}
		return harnessx.Result{Data: &finding.Finding{
			Parameter:     header,
			Attempt:       data.Attempt,
			Extra:         map[string]string{"evidence": strings.Join(evidence, "; ")},
			Informational: informational,
			Confidence:    finding.ConfidenceOf(reported, def.Confidence),
		}}, nil
	})
}
