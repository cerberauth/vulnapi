package authenticationbypass

import (
	"context"
	_ "embed"
	"errors"
	"net/http"

	"github.com/cerberauth/harnessx"
	hxcheckdef "github.com/cerberauth/harnessx/checkdef"
	"github.com/cerberauth/reportx"
	"github.com/cerberauth/vulnapi/auth"
	"github.com/cerberauth/vulnapi/finding"
	"github.com/cerberauth/vulnapi/findings"
	"github.com/cerberauth/vulnapi/internal/checkutil"
	"github.com/cerberauth/vulnapi/scan"
)

//go:embed check.yaml
var checkYAML []byte

var Def = findings.Catalog.MustParseCheckDefYAML("authentication_bypass", checkYAML)

// bypassConfidence keeps the check's confidence when the anonymous request
// succeeded like the authenticated one did. Without that baseline it is firm,
// and another answer which is not a known refusal, such as a 429, is tentative.
func bypassConfidence(res, baseline *finding.Response) reportx.Confidence {
	success := func(r *finding.Response) bool {
		return r.GetStatusCode() >= http.StatusOK && r.GetStatusCode() < http.StatusMultipleChoices
	}
	switch {
	case !success(res):
		return reportx.ConfidenceTentative
	case baseline == nil || !success(baseline):
		return reportx.ConfidenceFirm
	default:
		return ""
	}
}

var Check = hxcheckdef.NewResourceCheck(Def, func(ctx context.Context, target harnessx.Target, resource harnessx.Resource, _ harnessx.ResultStore) (harnessx.Result, error) {
	op, ok := checkutil.Operation(resource)
	if !ok {
		return harnessx.Result{Err: errors.New("authentication_bypass: resource missing *operation.Operation")}, nil
	}

	var baseline *finding.Response
	var authenticated *finding.Attempt
	if op.PrimarySecurityScheme().HasValidValue() {
		if baselineAttempt, err := finding.FetchWithoutRedirect(ctx, op, nil); err == nil {
			baseline, authenticated = baselineAttempt.Response, baselineAttempt
		}
	}

	attempt, err := finding.FetchWithoutRedirect(ctx, op, auth.MustNewNoAuthSecurityScheme())
	if err != nil {
		return harnessx.Result{}, err
	}
	if finding.IsRejected(attempt.Response, baseline) {
		return harnessx.Result{}, nil
	}

	// a second anonymous request rules out a transient answer
	confidence, confirmed := attempt.Confirm(ctx, bypassConfidence(attempt.Response, baseline), scan.GetTargetOptions(target).AllowUnsafeMethods, func(again *finding.Attempt) bool {
		return !finding.IsRejected(again.Response, baseline)
	})
	if !confirmed {
		return harnessx.Result{}, nil
	}

	return harnessx.Result{Data: &finding.Finding{
		Attempt:    attempt,
		Baseline:   authenticated,
		Confidence: confidence,
	}}, nil
},
	hxcheckdef.WithSkip(harnessx.SkipResourceWhen(func(_ context.Context, _ harnessx.Target, resource harnessx.Resource, _ harnessx.ResultStore) string {
		op, ok := checkutil.Operation(resource)
		if !ok {
			return "resource is missing operation data"
		}
		if op.PrimarySecurityScheme().GetType() == auth.None {
			return "operation has no authentication to bypass"
		}
		if op.AcceptsUnauthenticated() {
			return "operation declares an optional security requirement"
		}
		return ""
	})),
)

// Registrations declares the check to the scans.
var Registrations = []scan.Registration{{Check: Check, Targets: scan.KindAPI, Auth: scan.AuthAny, Aliases: []string{"generic.accept_unauthenticated_operation"}}}
