// Package crlf checks whether line breaks of a value end up in the response
// headers.
package crlf

import (
	"context"
	_ "embed"

	"github.com/cerberauth/vulnapi/finding"
	"github.com/cerberauth/vulnapi/findings"
	"github.com/cerberauth/vulnapi/openapi"
	"github.com/cerberauth/vulnapi/scan"
	"github.com/cerberauth/vulnapi/scan/injection"
)

//go:embed check.yaml
var checkYAML []byte

var Def = findings.Catalog.MustParseCheckDefYAML("crlf", checkYAML)

const injectedHeader = "X-Vulnapi-Crlf"

const (
	payload = "\r\n" + injectedHeader + ": 1"
	// header and cookie values cannot hold a line break: it is sent encoded,
	// for servers decoding them
	encodedPayload = "%0d%0a" + injectedHeader + ":%201"
)

var Check = injection.NewCheck(Def, injection.Technique{Locations: injection.Parameters, Probe: probe})

func probe(ctx context.Context, session *injection.Session, point openapi.InjectionPoint) (*finding.Attempt, string, error) {
	value := point.Value + payload
	if point.In == openapi.HeaderLocation || point.In == openapi.CookieLocation {
		value = point.Value + encodedPayload
	}
	attempt, err := session.Send(ctx, point, value)
	if err != nil {
		return nil, "", err
	}
	injected := func(a *finding.Attempt) bool { return a.Response.GetHeader().Get(injectedHeader) != "" }
	if !injected(attempt) || !session.Confirm(ctx, attempt, injected) {
		return nil, "", nil
	}
	return attempt, value, nil
}

// Registrations declares the check to the scans.
var Registrations = []scan.Registration{{Check: Check, Targets: scan.KindAPI}}
