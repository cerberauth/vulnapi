package httpheaderscachecontrolauthenticated

import (
	"context"
	_ "embed"
	"errors"
	"net/http"
	"strings"

	"github.com/cerberauth/cache-detective/cache/checks/cacheability"
	"github.com/cerberauth/harnessx"
	hxcheckdef "github.com/cerberauth/harnessx/checkdef"
	"github.com/cerberauth/reportx"
	"github.com/cerberauth/vulnapi/auth"
	"github.com/cerberauth/vulnapi/finding"
	"github.com/cerberauth/vulnapi/findings"
	"github.com/cerberauth/vulnapi/internal/checkutil"
	"github.com/cerberauth/vulnapi/scan"
	httpheadersfetch "github.com/cerberauth/vulnapi/scan/misconfiguration/http_headers_fetch"
)

//go:embed check.yaml
var checkYAML []byte

var Def = findings.Catalog.MustParseCheckDefYAML("http_headers_cache_control_authenticated", checkYAML)

var Check = hxcheckdef.NewResourceCheck(Def, func(_ context.Context, _ harnessx.Target, resource harnessx.Resource, store harnessx.ResultStore) (harnessx.Result, error) {
	op, ok := checkutil.Operation(resource)
	if !ok {
		return harnessx.Result{Err: errors.New("http_headers_cache_control_authenticated: resource missing *operation.Operation")}, nil
	}
	if op.PrimarySecurityScheme().GetType() == auth.None {
		return harnessx.Result{Skipped: true, SkipReason: "the request carries no credentials"}, nil
	}

	data, ok := checkutil.Dependency[*httpheadersfetch.FetchResult](store, httpheadersfetch.Check.ID, resource.ID)
	if !ok || data.Attempt == nil {
		return harnessx.Result{Err: errors.New("http_headers_cache_control_authenticated: missing fetch result dependency")}, nil
	}
	response := data.Attempt.Response
	if status := response.GetStatusCode(); status < http.StatusOK || status >= http.StatusMultipleChoices {
		return harnessx.Result{Skipped: true, SkipReason: "the response is not successful"}, nil
	}

	header := response.GetHeader()
	cacheControl := strings.Join(header.Values(httpheadersfetch.CacheControlHTTPHeader), ", ")
	if !sharedCacheable(cacheControl) {
		return harnessx.Result{}, nil
	}

	extra := map[string]string{}
	for key, name := range map[string]string{
		"cache_control": httpheadersfetch.CacheControlHTTPHeader,
		"pragma":        "Pragma",
		"expires":       "Expires",
		"vary":          "Vary",
	} {
		if values := header.Values(name); len(values) > 0 {
			extra[key] = strings.Join(values, ", ")
		}
	}
	return harnessx.Result{Data: &finding.Finding{
		Parameter: httpheadersfetch.CacheControlHTTPHeader,
		Attempt:   data.Attempt,
		Extra:     extra,
		// a response marked public is cacheable as a plain fact
		Confidence: publicConfidence(cacheControl),
	}}, nil
})

// sharedCacheable reports whether a Cache-Control value lets a shared cache
// reuse the response.
func publicConfidence(value string) reportx.Confidence {
	if cacheability.ParseCacheControl(value).Public {
		return reportx.ConfidenceConfirmed
	}
	return ""
}

func sharedCacheable(value string) bool {
	cc := cacheability.ParseCacheControl(value)
	return cc.Public || (!cc.NoStore && !cc.Private && !cc.NoCache)
}

// Registrations declares the check to the scans.
var Registrations = []scan.Registration{{Check: Check, Targets: scan.KindAPI}}
