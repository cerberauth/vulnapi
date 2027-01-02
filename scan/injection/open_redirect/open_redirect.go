// Package openredirect checks whether a value chooses where the API redirects.
package openredirect

import (
	"context"
	_ "embed"
	"net/http"
	"net/url"
	"strings"

	"github.com/cerberauth/vulnapi/finding"
	"github.com/cerberauth/vulnapi/findings"
	"github.com/cerberauth/vulnapi/openapi"
	"github.com/cerberauth/vulnapi/scan"
	"github.com/cerberauth/vulnapi/scan/injection"
)

//go:embed check.yaml
var checkYAML []byte

var Def = findings.Catalog.MustParseCheckDefYAML("open_redirect", checkYAML)

const host = "vulnapi-redirect.example"

// payloads are an absolute URL, a protocol-relative one, and the backslash
// form browsers read as protocol-relative.
var payloads = []string{"https://" + host + "/", "//" + host + "/", "/\\" + host + "/"}

var Check = injection.NewCheck(Def, injection.Technique{
	Locations: []openapi.Location{openapi.PathLocation, openapi.QueryLocation, openapi.BodyLocation},
	Probe:     probe,
})

func probe(ctx context.Context, session *injection.Session, point openapi.InjectionPoint) (*finding.Attempt, string, error) {
	for _, payload := range payloads {
		attempt, err := session.Send(ctx, point, payload)
		if err != nil {
			return nil, "", err
		}
		if redirectsToPayload(attempt) && session.Confirm(ctx, attempt, redirectsToPayload) {
			return attempt, payload, nil
		}
	}
	return nil, "", nil
}

func redirectsToPayload(attempt *finding.Attempt) bool {
	status := attempt.Response.GetStatusCode()
	if status < http.StatusMultipleChoices || status >= http.StatusBadRequest {
		return false
	}
	// browsers read backslashes as slashes
	location, err := url.Parse(strings.ReplaceAll(attempt.Response.GetHeader().Get("Location"), "\\", "/"))
	if err != nil {
		return false
	}
	return attempt.Request.URL.ResolveReference(location).Hostname() == host
}

// Registrations declares the check to the scans.
var Registrations = []scan.Registration{{Check: Check, Targets: scan.KindAPI}}
