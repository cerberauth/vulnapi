package httpverboseerrors

import (
	"bytes"
	"context"
	_ "embed"
	"errors"
	"net/http"
	"strings"

	"github.com/cerberauth/harnessx"
	hxcheckdef "github.com/cerberauth/harnessx/checkdef"
	verboseerrors "github.com/cerberauth/proxyaudit/proxy/checks/disclosure/verbose_errors"
	"github.com/cerberauth/vulnapi/finding"
	"github.com/cerberauth/vulnapi/findings"
	"github.com/cerberauth/vulnapi/internal/checkutil"
	"github.com/cerberauth/vulnapi/scan"
	"github.com/cerberauth/x/telemetryx/skipreason"
)

//go:embed check.yaml
var checkYAML []byte

var Def = findings.Catalog.MustParseCheckDefYAML("http_verbose_errors", checkYAML)

var Check = hxcheckdef.NewResourceCheck(Def, func(ctx context.Context, target harnessx.Target, resource harnessx.Resource, _ harnessx.ResultStore) (harnessx.Result, error) {
	op, ok := checkutil.Operation(resource)
	if !ok {
		return harnessx.Result{Err: errors.New("http_verbose_errors: resource missing *operation.Operation")}, nil
	}
	if !isSafe(op.Method) && !scan.GetTargetOptions(target).AllowUnsafeMethods {
		return harnessx.Result{Skipped: true, SkipReason: skipreason.New(skipreason.NeedsOptIn, "sending malformed "+op.Method+" requests needs --allow-unsafe-methods")}, nil
	}

	probes, err := malformedRequests(op)
	if err != nil {
		return harnessx.Result{}, err
	}
	if len(probes) == 0 {
		return harnessx.Result{Skipped: true, SkipReason: "no parameter or body to malform"}, nil
	}

	for _, p := range probes {
		attempt, err := finding.Fetch(ctx, p.operation, p.operation.PrimarySecurityScheme())
		if err != nil {
			return harnessx.Result{}, err
		}

		// an error page repeating the requested path discloses nothing
		body := attempt.Response.GetBody().Bytes()
		if path := p.operation.URL.Path; strings.Trim(path, "/") != "" {
			body = bytes.ReplaceAll(body, []byte(path), nil)
		}
		observations := verboseerrors.Inspect(p.operation.Method+" with a malformed "+p.parameter, body)
		if len(observations) == 0 {
			continue
		}

		evidence := make([]string, len(observations))
		for i, observation := range observations {
			evidence[i] = observation.Evidence
		}
		return harnessx.Result{Data: &finding.Finding{
			Parameter: p.parameter,
			Attempt:   attempt,
			Extra:     map[string]string{"evidence": strings.Join(evidence, "; ")},
		}}, nil
	}

	return harnessx.Result{}, nil
})

func isSafe(method string) bool {
	return method == http.MethodGet || method == http.MethodHead || method == http.MethodOptions
}

// Registrations declares the check to the scans.
var Registrations = []scan.Registration{{Check: Check, Targets: scan.KindAPI}}
