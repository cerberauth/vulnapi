package server

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/cerberauth/cobracurl"
	"github.com/cerberauth/harnessx"
	"github.com/cerberauth/reportx"
	"github.com/cerberauth/vulnapi/auth"
	"github.com/cerberauth/vulnapi/openapi"
	"github.com/cerberauth/vulnapi/request"
	"github.com/cerberauth/vulnapi/scan"
	"github.com/cerberauth/vulnapi/scenario"
	"golang.org/x/time/rate"
)

// Status is where a job is in its life.
type Status string

const (
	StatusQueued    Status = "queued"
	StatusRunning   Status = "running"
	StatusCompleted Status = "completed"
	StatusFailed    Status = "failed"
	StatusCancelled Status = "cancelled"
)

// Types of scans a job can ask for.
const (
	typeCurl    = "curl"
	typeOpenAPI = "openapi"
	typeGraphQL = "graphql"
)

// Request asks for a scan.
type Request struct {
	Type string `json:"type"`
	// Target is the URL to scan, the base URL of the API for an openapi scan.
	Target string `json:"target"`
	// Method and Data make the request of a curl scan.
	Method string `json:"method,omitempty"`
	Data   string `json:"data,omitempty"`
	// Document is the OpenAPI document, as JSON or YAML text.
	Document string `json:"document,omitempty"`
	// Credential names one of the credentials of the server.
	Credential   string   `json:"credential,omitempty"`
	Scans        []string `json:"scans,omitempty"`
	ExcludeScans []string `json:"exclude_scans,omitempty"`
	// Rate (e.g. 5/s) and Budget lower the limits of the server.
	Rate   string `json:"rate,omitempty"`
	Budget int    `json:"budget,omitempty"`
}

// spec is a validated Request.
type spec struct {
	Request
	target     *url.URL
	credential string
	rate       rate.Limit
}

func (s *Server) validate(request Request) (*spec, error) {
	validated := &spec{Request: request, rate: s.config.Rate}

	switch request.Type {
	case typeCurl, typeGraphQL:
		if request.Document != "" {
			return nil, errors.New("document is only used by openapi scans")
		}
	case typeOpenAPI:
		if request.Document == "" {
			return nil, errors.New("document is required by openapi scans")
		}
	default:
		return nil, fmt.Errorf("type must be one of: %s, %s, %s", typeCurl, typeOpenAPI, typeGraphQL)
	}

	target, err := url.Parse(request.Target)
	if err != nil || target.Host == "" || target.User != nil {
		return nil, errors.New("target must be an absolute URL without user information")
	}
	if !allowed(s.config.AllowedTargets, target) {
		return nil, fmt.Errorf("%w: %s", errTargetNotAllowed, target.Host)
	}
	if target.Path == "" {
		target.Path = "/"
	}
	validated.target = target

	if request.Credential != "" {
		credential, ok := s.config.Credentials[request.Credential]
		if !ok {
			return nil, fmt.Errorf("unknown credential %q", request.Credential)
		}
		validated.credential = credential
	}

	if request.Rate != "" {
		limiter, _, err := cobracurl.ParseRate(request.Rate)
		if err != nil {
			return nil, err
		}
		validated.rate = min(limiter.Limit(), s.config.Rate)
	}

	if request.Budget < 0 {
		return nil, errors.New("budget must be positive")
	}
	if request.Budget == 0 || request.Budget > s.config.Budget {
		validated.Budget = s.config.Budget
	}
	return validated, nil
}

// job is a scan and its outcome. Server.mu protects what changes.
type job struct {
	id    string
	owner string
	spec  *spec

	status     Status
	createdAt  time.Time
	startedAt  time.Time
	finishedAt time.Time
	cancel     context.CancelFunc
	report     *reportx.Report
	error      string
}

// Coverage counts the checks of a finished scan.
type Coverage struct {
	Run     int `json:"run"`
	Skipped int `json:"skipped"`
	Errored int `json:"errored"`
}

type view struct {
	ID         string     `json:"id"`
	Status     Status     `json:"status"`
	CreatedAt  time.Time  `json:"created_at"`
	StartedAt  *time.Time `json:"started_at,omitempty"`
	FinishedAt *time.Time `json:"finished_at,omitempty"`
	Coverage   *Coverage  `json:"coverage,omitempty"`
	// Findings counts the active findings by severity.
	Findings map[reportx.Severity]int `json:"findings,omitempty"`
	Error    string                   `json:"error,omitempty"`
}

func (j *job) view() view {
	v := view{ID: j.id, Status: j.status, CreatedAt: j.createdAt, Error: j.error}
	if !j.startedAt.IsZero() {
		v.StartedAt = &j.startedAt
	}
	if !j.finishedAt.IsZero() {
		v.FinishedAt = &j.finishedAt
	}
	if j.report != nil {
		v.Coverage = &Coverage{Run: j.report.Coverage.Run, Skipped: j.report.Coverage.Skipped, Errored: j.report.Coverage.Errored}
		v.Findings = map[reportx.Severity]int{}
		for _, f := range j.report.Findings {
			if f.Status == reportx.StatusActive {
				v.Findings[f.Severity]++
			}
		}
	}
	return v
}

func (s *Server) run(ctx context.Context, j *job) {
	ctx, cancel := context.WithTimeout(ctx, s.config.JobTimeout)
	defer cancel()

	s.mu.Lock()
	if j.status != StatusQueued {
		s.mu.Unlock()
		return
	}
	j.status, j.startedAt, j.cancel = StatusRunning, s.now(), cancel
	s.mu.Unlock()

	report, err := s.execute(ctx, j.spec)

	s.mu.Lock()
	defer s.mu.Unlock()
	j.finishedAt = s.now()
	switch {
	case j.status == StatusCancelled:
	case errors.Is(ctx.Err(), context.DeadlineExceeded):
		j.status, j.error = StatusFailed, "the scan took longer than allowed"
	case errors.Is(ctx.Err(), context.Canceled):
		j.status = StatusCancelled
	case err != nil:
		s.config.Logger.Warn("scan failed", "id", j.id, "error", string(redact([]byte(err.Error()), j.spec.credential)))
		j.status, j.error = StatusFailed, string(redact([]byte(err.Error()), j.spec.credential))
	default:
		j.status, j.report = StatusCompleted, report
	}
}

// client returns the client of one job, with its own limits.
func (s *Server) client(spec *spec) *request.Client {
	guard := &guardedTransport{next: http.DefaultTransport, targets: s.config.AllowedTargets, budget: int64(spec.Budget)}
	client := request.NewClientFromHTTPClient(&http.Client{Transport: guard, Timeout: 30 * time.Second}, rate.NewLimiter(spec.rate, 1))
	return client.WithUserAgent("vulnapi/" + s.config.Version)
}

func (s *Server) execute(ctx context.Context, spec *spec) (*reportx.Report, error) {
	client := s.client(spec)
	options := &scan.ScanOptions{
		Registry:     s.config.Registry,
		ToolVersion:  s.config.Version,
		IncludeScans: spec.Scans,
		ExcludeScans: spec.ExcludeScans,
		Budget:       spec.Budget,
		// keys are fetched past the client, and so past its guard
		JWT: scan.JWTOptions{NoKeyDiscovery: true},
	}

	built, err := newScan(ctx, spec, client, options)
	if err != nil {
		return nil, err
	}
	for _, op := range built.Operations {
		if !allowed(s.config.AllowedTargets, &op.URL) {
			return nil, fmt.Errorf("%w: %s", errTargetNotAllowed, op.URL.Host)
		}
	}

	report, _, err := built.Execute(ctx, nil)
	return report, err
}

// bearer returns value as an Authorization header: a value with a scheme is
// kept, a bare token is sent as a bearer one.
func bearer(value string) string {
	if strings.Contains(value, " ") {
		return value
	}
	return "Bearer " + value
}

func newScan(ctx context.Context, spec *spec, client *request.Client, options *scan.ScanOptions) (*scan.Scan, error) {
	switch spec.Type {
	case typeOpenAPI:
		doc, err := openapi.LoadFromData(ctx, []byte(spec.Document))
		if err != nil {
			return nil, fmt.Errorf("loading the document: %w", err)
		}
		doc.SetBaseUrl(spec.target)

		// OpenID Connect discovery follows the URL of the document
		credentials := auth.NewCredentialRegistry(auth.CredentialOptions{HTTPClient: client.Client})
		values := openapi.NewSecuritySchemeValues(map[string]interface{}{}).WithCredentials(credentials)
		if spec.credential != "" {
			token := strings.TrimPrefix(spec.credential, "Bearer ")
			values = values.WithDefault(&token)
		}
		return scenario.NewOpenAPIScan(ctx, harnessx.New(), doc, values, client, options)
	default:
		if spec.credential != "" {
			client.WithHeader(http.Header{auth.AuthorizationHeader: {bearer(spec.credential)}})
		}
		if spec.Type == typeGraphQL {
			return scenario.NewGraphQLScan(ctx, harnessx.New(), spec.target, client, options)
		}
		method := spec.Method
		if method == "" {
			method = http.MethodGet
		}
		return scenario.NewURLScan(ctx, harnessx.New(), method, spec.target, spec.Data, client, options)
	}
}
