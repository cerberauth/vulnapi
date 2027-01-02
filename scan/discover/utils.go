package discover

import (
	"bytes"
	"context"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"

	"github.com/cerberauth/harnessx"
	"github.com/cerberauth/proxyaudit/proxy/probebase"
	"github.com/cerberauth/proxyaudit/proxy/scanctx"
	"github.com/cerberauth/reportx"
	"github.com/cerberauth/vulnapi/auth"
	"github.com/cerberauth/vulnapi/finding"
	"github.com/cerberauth/vulnapi/operation"
	"github.com/cerberauth/vulnapi/scan/internal/proxypack"
	"github.com/cerberauth/vulnapi/seclist"
)

func ExtractBaseURL(inputURL *url.URL) *url.URL {
	return &url.URL{
		Scheme: inputURL.Scheme,
		Host:   inputURL.Host,
	}
}

// basePath returns the path the API of op is mounted at: what precedes the
// OpenAPI template when op comes from a contract, its own path otherwise.
func basePath(op *operation.Operation) string {
	docPath := op.GetOpenAPIDocPath()
	if docPath == nil {
		return op.URL.Path
	}
	segments := strings.Split(strings.TrimSuffix(op.URL.Path, "/"), "/")
	template := strings.Split(strings.Trim(*docPath, "/"), "/")
	if len(template) >= len(segments) {
		return "/"
	}
	return strings.Join(segments[:len(segments)-len(template)], "/")
}

// transport tells proxyaudit how many requests to send at once, and records
// whether the target answered any of them.
type transport struct {
	base        http.RoundTripper
	concurrency int

	mu       sync.Mutex
	answered bool
	err      error
}

func (t *transport) RateLimit() int {
	return t.concurrency
}

func (t *transport) RoundTrip(req *http.Request) (*http.Response, error) {
	resp, err := t.base.RoundTrip(req)

	t.mu.Lock()
	defer t.mu.Unlock()
	if err != nil {
		t.err = err
	} else {
		t.answered = true
	}
	return resp, err
}

// Probe requests the paths of signatures under the host root and the base path
// of op, and reports those whose response matches and differs from the one of a
// missing path. An error is returned when every request failed.
func Probe(ctx context.Context, signatures []probebase.PathSignature, op *operation.Operation, securityScheme *auth.SecurityScheme) ([]harnessx.Observation, error) {
	read, err := readOperation(op, securityScheme, basePath(op))
	if err != nil {
		return nil, err
	}
	data, err := proxypack.ScanContext(ctx, harnessx.Target{}, &harnessx.Resource{Data: read})
	if err != nil {
		return nil, err
	}
	sctx, ok := data.(*scanctx.ScanContext)
	if !ok {
		return nil, fmt.Errorf("unexpected scan context %T", data)
	}

	client := *sctx.HTTPClient
	tracked := &transport{base: client.Transport, concurrency: op.Concurrency()}
	if tracked.base == nil {
		tracked.base = http.DefaultTransport
	}
	client.Transport = tracked
	sctx.HTTPClient = &client

	observations, err := probebase.ProbePaths(ctx, sctx, read.URL.String(), signatures)
	if err != nil {
		return nil, err
	}
	if !tracked.answered && tracked.err != nil {
		return nil, fmt.Errorf("all requests failed: %w", tracked.err)
	}
	return observations, nil
}

// readOperation returns a GET of path on the host of op.
func readOperation(op *operation.Operation, securityScheme *auth.SecurityScheme, path string) (*operation.Operation, error) {
	read, err := op.Clone()
	if err != nil {
		return nil, err
	}
	read.Method, read.Body = http.MethodGet, nil
	read.URL = *ExtractBaseURL(&op.URL)
	read.URL.Path, read.URL.RawQuery, _ = strings.Cut(path, "?")
	read.SetSecuritySchemes([]*auth.SecurityScheme{securityScheme})
	return read, nil
}

// Attempt requests path, as reported by Probe, again to get its evidence.
func Attempt(ctx context.Context, op *operation.Operation, securityScheme *auth.SecurityScheme, path string) (*finding.Attempt, error) {
	read, err := readOperation(op, securityScheme, path)
	if err != nil {
		return nil, err
	}
	return finding.Fetch(ctx, read, securityScheme)
}

// URL returns the URL of path, as reported by Probe, on the host of op.
func URL(op *operation.Operation, path string) string {
	u := ExtractBaseURL(&op.URL)
	u.Path, u.RawQuery, _ = strings.Cut(path, "?")
	return u.String()
}

// scan probes signatures and returns a *finding.Finding naming every exposed
// URL, the first one giving its evidence, or nil if none is.
func scan(ctx context.Context, signatures []probebase.PathSignature, op *operation.Operation, securityScheme *auth.SecurityScheme) (*finding.Finding, error) {
	observations, err := Probe(ctx, signatures, op, securityScheme)
	if err != nil || len(observations) == 0 {
		return nil, err
	}

	exposed := make([]string, len(observations))
	for i, observation := range observations {
		exposed[i] = URL(op, observation.Metadata["path"])
	}
	attempt, err := Attempt(ctx, op, securityScheme, observations[0].Metadata["path"])
	if err != nil {
		return nil, err
	}

	return &finding.Finding{
		Parameter: exposed[0],
		Attempt:   attempt,
		Baseline:  baselineAttempt(observations[0]),
		// without a confidence of their own, matches take the check's
		Confidence: explicitConfidence(observations),
		Extra: map[string]string{
			"discovered_urls":  strings.Join(exposed, ", "),
			"discovered_count": strconv.Itoa(len(exposed)),
		},
	}, nil
}

// baselineAttempt is the answer to the missing path observation was compared
// to.
func baselineAttempt(observation harnessx.Observation) *finding.Attempt {
	if observation.Baseline == nil {
		return nil
	}
	req, err := http.NewRequest(observation.Baseline.Method, observation.Baseline.URL, nil)
	if err != nil {
		return nil
	}
	req.Header = observation.Baseline.RequestHeader
	return &finding.Attempt{Request: req, Response: &finding.Response{
		StatusCode: observation.Baseline.StatusCode,
		Header:     observation.Baseline.ResponseHeader,
		Body:       bytes.NewBuffer(observation.Baseline.ResponseBody),
	}}
}

func pathSignatures(paths []string, match func(string) contentSignature) []probebase.PathSignature {
	signatures := make([]probebase.PathSignature, len(paths))
	for i, p := range paths {
		signatures[i] = probebase.PathSignature{Path: "/" + strings.TrimPrefix(p, "/"), Match: match(p)}
	}
	return signatures
}

// ScanURLs probes scanUrls (see Probe), expecting of each the content of the
// file it names.
func ScanURLs(ctx context.Context, scanUrls []string, op *operation.Operation, securityScheme *auth.SecurityScheme) (*finding.Finding, error) {
	return scan(ctx, pathSignatures(scanUrls, fileSignature), op, securityScheme)
}

// ScanSecList probes every path of the embedded sec list listName (see
// Probe). The paths of extra are probed with their own signature.
func ScanSecList(ctx context.Context, name string, listName string, op *operation.Operation, securityScheme *auth.SecurityScheme, extra ...probebase.PathSignature) (*finding.Finding, error) {
	list, err := seclist.NewSecListFromEmbeddedFile(name, listName)
	if err != nil {
		return nil, err
	}

	known := make(map[string]bool, len(extra))
	for _, signature := range extra {
		known[signature.Path] = true
	}
	signatures := append([]probebase.PathSignature(nil), extra...)
	for _, signature := range pathSignatures(list.Items, func(p string) contentSignature { return secListSignature(listName, p) }) {
		if !known[signature.Path] {
			signatures = append(signatures, signature)
		}
	}

	return scan(ctx, signatures, op, securityScheme)
}

// explicitConfidence is the highest confidence the signatures of observations
// set, empty when none does.
func explicitConfidence(observations []harnessx.Observation) reportx.Confidence {
	explicit := slices.DeleteFunc(slices.Clone(observations), func(o harnessx.Observation) bool { return o.Confidence == "" })
	return finding.ConfidenceOf(explicit, "")
}
