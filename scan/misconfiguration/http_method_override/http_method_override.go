package httpmethodoverride

import (
	"context"
	_ "embed"
	"errors"
	"mime"
	"net/http"
	"slices"

	"github.com/cerberauth/harnessx"
	hxcheckdef "github.com/cerberauth/harnessx/checkdef"
	"github.com/cerberauth/vulnapi/finding"
	"github.com/cerberauth/vulnapi/findings"
	"github.com/cerberauth/vulnapi/operation"
	"github.com/cerberauth/vulnapi/scan"
)

//go:embed check.yaml
var checkYAML []byte

var Def = findings.Catalog.MustParseCheckDefYAML("http_method_override", checkYAML)

// safeHTTPMethods are sent on the wire by default. A server that ignores the
// override header executes the wire method, so unsafe methods are only sent
// when the scan allows them (--allow-unsafe-methods).
var safeHTTPMethods = []string{
	http.MethodGet,
	http.MethodHead,
	http.MethodOptions,
}

var unsafeHTTPMethods = []string{
	http.MethodPost,
	http.MethodPut,
	http.MethodPatch,
	http.MethodDelete,
}

func wireMethods(target harnessx.Target) []string {
	if scan.GetTargetOptions(target).AllowUnsafeMethods {
		return append(slices.Clone(safeHTTPMethods), unsafeHTTPMethods...)
	}
	return safeHTTPMethods
}

// header names are canonicalised, so spellings differing by case only are one
var methodOverrideHeaders = []string{
	"X-HTTP-Method-Override",
	"X-HTTP-Method",
	"X-Method-Override",
}

var methodOverrideQueryParams = []string{
	"_method",
	"method",
	"httpMethod",
	"_httpMethod",
}

// sameAnswer reports whether an overridden request got the answer of the
// operation: a matching status alone is not enough when the body is of another
// kind, such as an error page.
func sameAnswer(overridden, operation *finding.Response) bool {
	return overridden.GetStatusCode() == operation.GetStatusCode() &&
		mediaType(overridden) == mediaType(operation)
}

func mediaType(response *finding.Response) string {
	mt, _, err := mime.ParseMediaType(response.GetHeader().Get("Content-Type"))
	if err != nil {
		return ""
	}
	return mt
}

var Check = hxcheckdef.NewResourceCheck(Def, func(ctx context.Context, target harnessx.Target, resource harnessx.Resource, _ harnessx.ResultStore) (harnessx.Result, error) {
	op, ok := harnessx.ResourceDataAs[*operation.Operation](resource)
	if !ok {
		return harnessx.Result{Err: errors.New("http_method_override: resource missing *operation.Operation")}, nil
	}
	securityScheme := op.PrimarySecurityScheme()

	newOperation, err := op.Clone()
	if err != nil {
		return harnessx.Result{}, err
	}

	initialAttempt, err := finding.Fetch(ctx, newOperation, securityScheme)
	if err != nil {
		return harnessx.Result{}, err
	}

	if initialAttempt.Response.GetStatusCode() == http.StatusMethodNotAllowed {
		return harnessx.Result{Skipped: true, SkipReason: "operation already returns 405 for its own method"}, nil
	}

	// Look for a wire method the operation rejects: the first one answering
	// 405, else the first one answering differently from the operation's
	// own method.
	var methodAttempt *finding.Attempt
	for _, method := range wireMethods(target) {
		if method == op.Method {
			continue
		}

		newOperation, err = op.Clone()
		if err != nil {
			return harnessx.Result{}, err
		}

		newOperation.Method = method
		attempt, err := finding.Fetch(ctx, newOperation, securityScheme)
		if err != nil {
			return harnessx.Result{}, err
		}
		statusCode := attempt.Response.GetStatusCode()
		if statusCode == http.StatusMethodNotAllowed {
			methodAttempt = attempt
			break
		}
		if methodAttempt == nil && statusCode != initialAttempt.Response.GetStatusCode() {
			methodAttempt = attempt
		}
	}

	if methodAttempt == nil {
		return harnessx.Result{}, nil
	}

	var overrideAccepted = false
	var attempt *finding.Attempt
	var winningOperation *operation.Operation
	newOperationMethod := methodAttempt.Request.Method
	for _, header := range methodOverrideHeaders {
		newOperation, err = op.Clone()
		if err != nil {
			return harnessx.Result{}, err
		}

		newOperation.Header.Set(header, op.Method)
		newOperation.Method = newOperationMethod
		attempt, err = finding.Fetch(ctx, newOperation, securityScheme)
		if err != nil {
			return harnessx.Result{}, err
		}

		if sameAnswer(attempt.Response, initialAttempt.Response) {
			overrideAccepted = true
			winningOperation = newOperation
			break
		}
	}

	if !overrideAccepted {
		for _, queryParam := range methodOverrideQueryParams {
			newOperation, err = op.Clone()
			if err != nil {
				return harnessx.Result{}, err
			}

			newOperationQueryValues := newOperation.URL.Query()
			newOperationQueryValues.Set(queryParam, op.Method)
			newOperation.URL.RawQuery = newOperationQueryValues.Encode()
			newOperation.Method = newOperationMethod
			attempt, err = finding.Fetch(ctx, newOperation, securityScheme)
			if err != nil {
				return harnessx.Result{}, err
			}

			if sameAnswer(attempt.Response, initialAttempt.Response) {
				overrideAccepted = true
				winningOperation = newOperation
				break
			}
		}
	}

	if !overrideAccepted {
		return harnessx.Result{}, nil
	}

	// a second overridden request rules out a transient answer
	confidence, confirmed := attempt.Confirm(ctx, "", scan.GetTargetOptions(target).AllowUnsafeMethods, func(again *finding.Attempt) bool {
		return sameAnswer(again.Response, initialAttempt.Response)
	})
	if !confirmed {
		return harnessx.Result{}, nil
	}

	return harnessx.Result{Data: &finding.Finding{
		Attempt:    attempt,
		Baseline:   initialAttempt,
		Confidence: confidence,
		Data:       winningOperation,
	}}, nil
})

// Registrations declares the check to the scans.
var Registrations = []scan.Registration{{Check: Check, Targets: scan.KindAPI}}
