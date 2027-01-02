// Package proxycors runs proxyaudit's CORS probes against each operation and
// adapts what they observe to vulnapi checks.
package proxycors

import (
	"context"
	"errors"
	"slices"
	"strings"

	"github.com/cerberauth/harnessx"
	hxcheckdef "github.com/cerberauth/harnessx/checkdef"
	"github.com/cerberauth/harnessx/embed"
	"github.com/cerberauth/proxyaudit/proxy/checks/headers/cors"
	"github.com/cerberauth/proxyaudit/proxy/probebase"
	"github.com/cerberauth/vulnapi/finding"
	"github.com/cerberauth/vulnapi/findings"
	"github.com/cerberauth/vulnapi/scan"
	"github.com/cerberauth/vulnapi/scan/internal/proxypack"
)

const originHeader = "Access-Control-Allow-Origin"

// contextID is the internal check building what the probes read.
const contextID harnessx.CheckID = "proxy.cors.context"

// misconfiguration is the most severe finding of the probes.
const misconfiguration harnessx.FindingID = "cors-misconfiguration"

var checks = func() []harnessx.Check {
	pack := embed.MustChecks([]harnessx.Check{cors.Check}, embed.Options{
		Scope:     harnessx.ScopePerResource,
		Context:   proxypack.ScanContext,
		ContextID: contextID,
	})
	// the vulnapi checks report the observations, not proxyaudit's
	for i := range pack {
		pack[i].Internal = true
		pack[i].Findings = catalogFindings(pack[i].Findings)
	}
	return pack
}()

// catalogFindings returns vulnapi's definitions of declared: the engine refuses
// a finding defined twice with different scores.
func catalogFindings(declared []harnessx.Finding) []harnessx.Finding {
	var out []harnessx.Finding
	for _, def := range findings.Catalog.All() {
		if slices.ContainsFunc(declared, func(f harnessx.Finding) bool { return string(f.ID) == def.ID }) {
			out = append(out, def.Finding())
		}
	}
	return out
}

// Checks returns the internal checks the CORS adapters depend on.
func Checks() []harnessx.Check {
	return slices.Clone(checks)
}

// Registrations declares the internal checks the adapters depend on.
var Registrations = func() []scan.Registration {
	var registrations []scan.Registration
	for _, check := range checks {
		registrations = append(registrations, scan.Registration{Check: check, Targets: scan.KindAPI, Preparation: check.ID == contextID})
	}
	return registrations
}()

// NewCheck reports what the CORS probes observed with one of codes. A check not
// looking for missing headers is skipped when CORS is not configured.
func NewCheck(def hxcheckdef.CheckDef, codes ...string) harnessx.Check {
	reportsMissing := slices.Contains(codes, cors.CodeMissing)
	return hxcheckdef.NewResourceCheck(def, func(_ context.Context, _ harnessx.Target, resource harnessx.Resource, store harnessx.ResultStore) (harnessx.Result, error) {
		observed, ok := store.GetForResource(cors.Check.ID, resource.ID)
		if !ok {
			return harnessx.Result{Err: errors.New(def.ID + ": missing CORS probe result")}, nil
		}
		if observed.Err != nil {
			return harnessx.Result{Err: observed.Err}, nil
		}
		if observed.Skipped {
			return harnessx.Result{Skipped: true, SkipReason: observed.SkipReason}, nil
		}

		var evidence []string
		var reported []harnessx.Observation
		var findingID harnessx.FindingID
		missing, configured := false, false
		for _, observation := range observed.Observations {
			code := observation.Metadata[probebase.MetadataCode]
			if code == cors.CodeMissing {
				missing = true
			} else {
				configured = true
			}
			if !slices.Contains(codes, code) {
				continue
			}
			evidence = append(evidence, observation.Evidence)
			reported = append(reported, observation)
			// a check declaring one finding reports it whatever proxyaudit's is
			if len(def.Findings) > 1 && findingID != misconfiguration {
				findingID = observation.FindingID
			}
		}
		// proxyaudit only looks at the arbitrary origin and the preflight to
		// call CORS missing: the other probes may still have been granted
		if missing && !configured && !reportsMissing {
			return harnessx.Result{Skipped: true, SkipReason: "CORS is not configured"}, nil
		}
		if len(evidence) == 0 || (reportsMissing && configured) {
			return harnessx.Result{}, nil
		}

		return harnessx.Result{Data: &finding.Finding{
			Parameter:        originHeader,
			Exchange:         reported[0].Exchange,
			BaselineExchange: reported[0].Baseline,
			Extra:            map[string]string{"evidence": strings.Join(evidence, "; ")},
			FindingID:        findingID,
			// reporting CORS as missing is built from the absence of the others
			Confidence: finding.ConfidenceOf(reported, def.Confidence),
		}}, nil
	})
}
