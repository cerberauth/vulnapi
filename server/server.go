// Package server runs scans requested over HTTP: a client submits a job, polls
// its status and downloads its report.
package server

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/cerberauth/reportx"
	"github.com/cerberauth/reportx/format"
	"github.com/cerberauth/vulnapi/scan"
	"golang.org/x/time/rate"
)

const (
	maxRequestSize = 2 << 20
	// maxStoredJobs bounds the memory the jobs waiting for their TTL use.
	maxStoredJobs = 1000
)

// Config configures a Server.
type Config struct {
	// AllowedTargets lists the hosts jobs can send requests to: a host name,
	// matching any port, a host:port, or *.example.com for the subdomains of
	// example.com.
	AllowedTargets []string
	// Credentials maps the names jobs refer to credentials by to their values.
	Credentials map[string]string

	// Token is the static bearer token clients authenticate with. JWT
	// validates their bearer token instead. With neither, requests are only
	// accepted when addressed to a loopback host.
	Token string
	JWT   *JWTConfig

	Workers int
	// QueueSize is how many jobs can wait for a worker.
	QueueSize int
	// Budget and Rate bound each job, which can ask for less.
	Budget     int
	Rate       rate.Limit
	JobTimeout time.Duration
	// TTL is how long a finished job is kept.
	TTL time.Duration

	Version string
	Logger  *slog.Logger

	// Registry holds the checks jobs choose from, the ones of vulnapi when nil.
	Registry *scan.Registry
}

// Server keeps the jobs in memory and runs them on a bounded pool of workers.
type Server struct {
	config Config
	auth   authenticator
	queue  chan *job

	mu   sync.Mutex
	jobs map[string]*job
	now  func() time.Time
}

// New returns a Server, or an error when config would leave it open or unable
// to scan. Call Run to execute the jobs it accepts.
func New(ctx context.Context, config Config) (*Server, error) {
	if len(config.AllowedTargets) == 0 {
		return nil, errors.New("at least one allowed target is required")
	}
	if config.Workers <= 0 || config.QueueSize <= 0 || config.Budget <= 0 || config.Rate <= 0 || config.TTL <= 0 || config.JobTimeout <= 0 {
		return nil, errors.New("workers, queue size, budget, rate, job timeout and TTL must be positive")
	}
	if config.Logger == nil {
		config.Logger = slog.New(slog.DiscardHandler)
	}

	auth, err := newAuthenticator(ctx, config)
	if err != nil {
		return nil, err
	}

	return &Server{
		config: config,
		auth:   auth,
		queue:  make(chan *job, config.QueueSize),
		jobs:   map[string]*job{},
		now:    time.Now,
	}, nil
}

// Run executes the queued jobs until ctx is done, then cancels the ones still
// running and returns.
func (s *Server) Run(ctx context.Context) {
	var workers sync.WaitGroup
	for range s.config.Workers {
		workers.Add(1)
		go func() {
			defer workers.Done()
			for {
				select {
				case <-ctx.Done():
					return
				case j := <-s.queue:
					s.run(ctx, j)
				}
			}
		}()
	}
	workers.Wait()
}

// Handler serves the API described in openapi.yaml.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /scans", s.createScan)
	mux.HandleFunc("GET /scans/{id}", s.getScan)
	mux.HandleFunc("GET /scans/{id}/report", s.getReport)
	mux.HandleFunc("DELETE /scans/{id}", s.cancelScan)

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		for name, value := range securityHeaders {
			w.Header().Set(name, value)
		}
		owner, err := s.auth.authenticate(r)
		if err != nil {
			w.Header().Set("WWW-Authenticate", "Bearer")
			writeError(w, http.StatusUnauthorized, "authentication is required")
			return
		}
		mux.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), ownerKey{}, owner)))
	})
}

// securityHeaders tell a browser not to render, frame nor keep the responses.
var securityHeaders = map[string]string{
	"Cache-Control":           "no-store",
	"Content-Security-Policy": "default-src 'none'; frame-ancestors 'none'",
	"Referrer-Policy":         "no-referrer",
	"X-Content-Type-Options":  "nosniff",
	"X-Frame-Options":         "DENY",
}

type ownerKey struct{}

func owner(r *http.Request) string {
	value, _ := r.Context().Value(ownerKey{}).(string)
	return value
}

func writeJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}

func writeError(w http.ResponseWriter, status int, message string) {
	writeJSON(w, status, map[string]string{"error": message})
}

func (s *Server) createScan(w http.ResponseWriter, r *http.Request) {
	// a browser cannot send this content type to another origin without a
	// preflight, which is not answered
	if mediaType, _, _ := strings.Cut(r.Header.Get("Content-Type"), ";"); strings.TrimSpace(mediaType) != "application/json" {
		writeError(w, http.StatusUnsupportedMediaType, "the body must be application/json")
		return
	}

	var request Request
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxRequestSize))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&request); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request: "+err.Error())
		return
	}
	spec, err := s.validate(request)
	if errors.Is(err, errTargetNotAllowed) {
		writeError(w, http.StatusForbidden, err.Error())
		return
	}
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	j := &job{id: rand.Text(), owner: owner(r), spec: spec, status: StatusQueued, createdAt: s.now()}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.prune()
	if len(s.jobs) >= maxStoredJobs {
		writeError(w, http.StatusTooManyRequests, "too many jobs, try again later")
		return
	}
	select {
	case s.queue <- j:
	default:
		writeError(w, http.StatusTooManyRequests, "the queue is full, try again later")
		return
	}
	s.jobs[j.id] = j

	w.Header().Set("Location", "/scans/"+j.id)
	writeJSON(w, http.StatusAccepted, j.view())
}

// prune forgets the jobs finished for longer than the TTL. s.mu must be held.
func (s *Server) prune() {
	for id, j := range s.jobs {
		if !j.finishedAt.IsZero() && s.now().Sub(j.finishedAt) > s.config.TTL {
			delete(s.jobs, id)
		}
	}
}

// find returns the job of the request, when it belongs to its sender. s.mu
// must be held.
func (s *Server) find(r *http.Request) (*job, bool) {
	s.prune()
	j, ok := s.jobs[r.PathValue("id")]
	if !ok || j.owner != owner(r) {
		return nil, false
	}
	return j, true
}

func (s *Server) getScan(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	j, ok := s.find(r)
	if !ok {
		writeError(w, http.StatusNotFound, "unknown scan")
		return
	}
	writeJSON(w, http.StatusOK, j.view())
}

var reportContentTypes = map[format.FormatName]string{
	format.FormatJSON:     "application/json",
	format.FormatSARIF:    "application/sarif+json",
	format.FormatHTML:     "text/html; charset=utf-8",
	format.FormatMarkdown: "text/markdown; charset=utf-8",
}

func (s *Server) getReport(w http.ResponseWriter, r *http.Request) {
	name := r.URL.Query().Get("format")
	if name == "" {
		name = string(format.FormatJSON)
	}
	if !slices.Contains(format.FormatNames, format.FormatName(name)) {
		writeError(w, http.StatusBadRequest, fmt.Sprintf("unknown report format %q", name))
		return
	}
	formatter, err := format.NewFormatter(name)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	s.mu.Lock()
	j, ok := s.find(r)
	var report *reportx.Report
	var credential string
	if ok {
		report, credential = j.report, j.spec.credential
	}
	s.mu.Unlock()
	if !ok {
		writeError(w, http.StatusNotFound, "unknown scan")
		return
	}
	if report == nil {
		writeError(w, http.StatusConflict, "the scan has no report")
		return
	}

	var content bytes.Buffer
	if err := report.WriteTo(r.Context(), &content, formatter); err != nil {
		s.config.Logger.ErrorContext(r.Context(), "writing report", "error", err)
		writeError(w, http.StatusInternalServerError, "the report cannot be written")
		return
	}

	contentType := reportContentTypes[format.FormatName(name)]
	if contentType == "" {
		contentType = "text/plain; charset=utf-8"
	}
	w.Header().Set("Content-Type", contentType)
	// the report embeds what the target answered
	w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'; sandbox")
	_, _ = w.Write(redact(content.Bytes(), credential))
}

func (s *Server) cancelScan(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	j, ok := s.find(r)
	if !ok {
		writeError(w, http.StatusNotFound, "unknown scan")
		return
	}
	switch j.status {
	case StatusQueued:
		j.status, j.finishedAt = StatusCancelled, s.now()
	case StatusRunning:
		j.status = StatusCancelled
		j.cancel()
	}
	w.WriteHeader(http.StatusNoContent)
}

// IsLoopback reports whether address, a host with an optional port, only
// reaches this machine.
func IsLoopback(address string) bool {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		host = strings.Trim(address, "[]")
	}
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}
