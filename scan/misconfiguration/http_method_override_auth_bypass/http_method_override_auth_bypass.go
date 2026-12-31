package httpmethodoverrideauthbypass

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
	"github.com/cerberauth/vulnapi/operation"
	"github.com/cerberauth/vulnapi/scan"
	httpmethodoverride "github.com/cerberauth/vulnapi/scan/misconfiguration/http_method_override"
)

//go:embed check.yaml
var checkYAML []byte

var Def = findings.Catalog.MustParseCheckDefYAML("http_method_override_auth_bypass", checkYAML)

func winningOperationOf(store harnessx.ResultStore, resourceID string) (*operation.Operation, bool) {
	res, ok := store.GetForResource(httpmethodoverride.Check.ID, resourceID)
	if !ok {
		return nil, false
	}
	f, ok := harnessx.DataAs[*finding.Finding](res)
	if !ok || f == nil {
		return nil, false
	}
	op, ok := f.Data.(*operation.Operation)
	return op, ok
}

// overrideConfidence is tentative when the anonymous override did not succeed,
// only failed to be refused.
func overrideConfidence(res *finding.Response) reportx.Confidence {
	if status := res.GetStatusCode(); status < http.StatusOK || status >= http.StatusMultipleChoices {
		return reportx.ConfidenceTentative
	}
	return ""
}

var Check = hxcheckdef.NewResourceCheck(Def, func(ctx context.Context, target harnessx.Target, resource harnessx.Resource, store harnessx.ResultStore) (harnessx.Result, error) {
	_, ok := checkutil.Operation(resource)
	if !ok {
		return harnessx.Result{Err: errors.New("http_method_override_auth_bypass: resource missing *operation.Operation")}, nil
	}

	winningOperation, ok := winningOperationOf(store, resource.ID)
	if !ok {
		return harnessx.Result{Err: errors.New("http_method_override_auth_bypass: missing method-override result from dependency")}, nil
	}

	attempt, err := finding.Fetch(ctx, winningOperation, auth.MustNewNoAuthSecurityScheme())
	if err != nil {
		return harnessx.Result{}, err
	}
	if finding.IsUnauthorizedStatusCodeOrSimilar(attempt.Response) {
		return harnessx.Result{}, nil
	}

	confidence, confirmed := attempt.Confirm(ctx, overrideConfidence(attempt.Response), scan.GetTargetOptions(target).AllowUnsafeMethods, func(again *finding.Attempt) bool {
		return !finding.IsUnauthorizedStatusCodeOrSimilar(again.Response)
	})
	if !confirmed {
		return harnessx.Result{}, nil
	}

	return harnessx.Result{Data: &finding.Finding{
		Confidence: confidence,
		Attempt:    attempt,
	}}, nil
},
	hxcheckdef.WithSkip(harnessx.SkipResourceWhen(func(_ context.Context, _ harnessx.Target, resource harnessx.Resource, store harnessx.ResultStore) string {
		op, ok := checkutil.Operation(resource)
		if !ok {
			return "resource is missing operation data"
		}
		if op.PrimarySecurityScheme().GetType() == auth.None {
			return "operation has no authentication to bypass"
		}
		if _, ok := winningOperationOf(store, resource.ID); !ok {
			return "no HTTP method override was found to bypass authentication with"
		}
		return ""
	})),
)

// Registrations declares the check to the scans.
var Registrations = []scan.Registration{{Check: Check, Targets: scan.KindAPI, Auth: scan.AuthAny}}
