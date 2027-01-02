// Package replay sends the request of an identity again with the credentials
// of another one: an answer returning the same object is an authorization gap.
package replay

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"strconv"
	"strings"

	"github.com/cerberauth/harnessx"
	hxcheckdef "github.com/cerberauth/harnessx/checkdef"
	"github.com/cerberauth/reportx"
	"github.com/cerberauth/vulnapi/auth"
	"github.com/cerberauth/vulnapi/finding"
	"github.com/cerberauth/vulnapi/internal/checkutil"
	"github.com/cerberauth/vulnapi/operation"
	"github.com/cerberauth/vulnapi/scan"
)

// Kind is which operations a check replays.
type Kind int

const (
	// Objects are the operations designating an object.
	Objects Kind = iota
	// Functions are the others.
	Functions
)

// NewCheck returns a replay check.
func NewCheck(def hxcheckdef.CheckDef, kind Kind) harnessx.Check {
	return hxcheckdef.NewResourceCheck(def, func(ctx context.Context, target harnessx.Target, resource harnessx.Resource, _ harnessx.ResultStore) (harnessx.Result, error) {
		op, ok := checkutil.Operation(resource)
		if !ok {
			return harnessx.Result{Err: errors.New(def.ID + ": resource missing *operation.Operation")}, nil
		}
		return run(ctx, scan.GetTargetOptions(target), op, kind)
	}, hxcheckdef.WithRequiresIdentities(2))
}

func skipped(reason string) (harnessx.Result, error) {
	return harnessx.Result{Skipped: true, SkipReason: reason}, nil
}

func run(ctx context.Context, target scan.TargetOptions, op *operation.Operation, kind Kind) (harnessx.Result, error) {
	scheme := op.PrimarySecurityScheme()
	switch {
	case len(target.Identities) == 0:
		return skipped("no second identity configured")
	case scheme.GetType() == auth.None || !scheme.HasValidValue():
		return skipped("the operation is sent without credentials")
	case op.AcceptsUnauthenticated():
		return skipped("operation allows anonymous access")
	case !isSafe(op.Method) && !target.AllowUnsafeMethods:
		return skipped("replaying " + op.Method + " requests needs --allow-unsafe-methods")
	}

	request, err := op.Clone()
	if err != nil {
		return harnessx.Result{}, err
	}
	var objects []string
	if kind == Objects {
		objects = withObjectIDs(request, target.ObjectIDs)
	}
	if HasObjectParameter(op) != (kind == Objects) && len(objects) == 0 {
		if kind == Objects {
			return skipped("the operation designates no object")
		}
		return skipped("the operation designates an object, see broken_authorization.object_replay")
	}

	identities := target.Identities
	if kind == Functions {
		// an administrator calling the functions of a user is expected
		identities = slices.DeleteFunc(slices.Clone(identities), func(identity scan.Identity) bool {
			return morePrivileged(identity.Role, target.PrimaryIdentity.Role)
		})
		if len(identities) == 0 {
			return skipped("the other identities are more privileged than the scanned one")
		}
	}

	baseline, err := finding.Fetch(ctx, request, scheme)
	if err != nil {
		return harnessx.Result{}, err
	}
	if status := baseline.Response.GetStatusCode(); status < http.StatusOK || status >= http.StatusMultipleChoices {
		return skipped("the request of the first identity did not succeed: " + strconv.Itoa(status))
	}

	replayed := false
	for _, identity := range identities {
		value, ok := identity.Value(scheme.GetName())
		if !ok {
			continue
		}
		replayed = true

		attempt, err := send(ctx, request, scheme, value)
		if err != nil {
			return harnessx.Result{}, err
		}
		if !sameObject(baseline.Response, attempt.Response) {
			continue
		}

		// what anybody reads is not protected by any authorization
		anonymous, err := fetchAs(ctx, request, auth.MustNewNoAuthSecurityScheme())
		if err != nil {
			return harnessx.Result{}, err
		}
		if sameObject(baseline.Response, anonymous.Response) {
			return harnessx.Result{}, nil
		}

		extra := map[string]string{
			"identity":        identity.Name,
			"baseline_status": strconv.Itoa(baseline.Response.GetStatusCode()),
			"baseline_body":   truncate(baseline.Response.GetBody().String()),
		}
		if identity.Role != "" {
			extra["identity_role"] = identity.Role
		}
		// both identities may be allowed to get this answer, unless the user
		// says the first one owns the object
		parameter, level := "authorization", reportx.ConfidenceTentative
		if len(objects) > 0 {
			parameter, level = strings.Join(objects, ", "), reportx.ConfidenceFirm
		}
		// a second replay rules out a transient answer
		confidence, confirmed := attempt.Confirm(ctx, level, target.AllowUnsafeMethods, func(again *finding.Attempt) bool {
			return sameObject(baseline.Response, again.Response)
		})
		if !confirmed {
			continue
		}
		return harnessx.Result{Data: &finding.Finding{
			Parameter:  parameter,
			Attempt:    attempt,
			Baseline:   baseline,
			Extra:      extra,
			Confidence: confidence,
		}}, nil
	}

	if !replayed {
		return skipped("no other identity has a credential for security scheme " + scheme.GetName())
	}
	return harnessx.Result{}, nil
}

// send replays request with value as the credential of scheme.
func send(ctx context.Context, request *operation.Operation, scheme *auth.SecurityScheme, value string) (*finding.Attempt, error) {
	other, err := scheme.WithValue(value)
	if err != nil {
		return nil, err
	}
	return fetchAs(ctx, request, other)
}

func fetchAs(ctx context.Context, request *operation.Operation, scheme *auth.SecurityScheme) (*finding.Attempt, error) {
	replay, err := request.Clone()
	if err != nil {
		return nil, err
	}
	replay.SetSecuritySchemes([]*auth.SecurityScheme{scheme})
	return finding.Fetch(ctx, replay, scheme)
}

const maxBaselineEvidence = 2048

func truncate(body string) string {
	if len(body) > maxBaselineEvidence {
		return body[:maxBaselineEvidence]
	}
	return body
}

func isSafe(method string) bool {
	return method == http.MethodGet || method == http.MethodHead || method == http.MethodOptions
}
