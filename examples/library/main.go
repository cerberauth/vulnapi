// Command library scans an API with vulnapi as a Go library: it registers a
// check of its own next to the ones of vulnapi, and prints what they find.
//
//	go run ./examples/library http://localhost:8080/
package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"

	"github.com/cerberauth/harnessx"
	"github.com/cerberauth/reportx"
	"github.com/cerberauth/vulnapi/finding"
	"github.com/cerberauth/vulnapi/operation"
	"github.com/cerberauth/vulnapi/request"
	"github.com/cerberauth/vulnapi/scan"
	"github.com/cerberauth/vulnapi/scan/checks"
	"github.com/cerberauth/vulnapi/scenario"
)

// debugHeaderCheck reports the responses with an X-Debug header.
var debugHeaderCheck = harnessx.Check{
	ID:          "example.debug_header",
	Name:        "Debug Header",
	Description: "Responses carry an X-Debug header.",
	Scope:       harnessx.ScopePerResource,
	Findings: []harnessx.Finding{{
		ID:          "example-debug-header",
		Name:        "Debug Header Exposed",
		Description: "The X-Debug header discloses how the API works.",
		CVSSVector:  "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N",
		CVSSScore:   6.9,
		CWEID:       "CWE-200",
		OWASP:       "API8:2023",
	}},
	Cost: harnessx.Cost{Requests: 1},
	RunResource: func(ctx context.Context, _ harnessx.Target, resource harnessx.Resource, _ harnessx.ResultStore) (harnessx.Result, error) {
		op, ok := harnessx.ResourceDataAs[*operation.Operation](resource)
		if !ok {
			return harnessx.Result{}, errors.New("resource has no operation")
		}
		attempt, err := finding.Fetch(ctx, op, op.PrimarySecurityScheme())
		if err != nil {
			return harnessx.Result{}, err
		}
		if attempt.Response.GetHeader().Get("X-Debug") == "" {
			return harnessx.Result{}, nil
		}
		return harnessx.DataResult(&finding.Finding{Parameter: "X-Debug", Attempt: attempt}), nil
	},
}

// registrations are the checks of this module. The vulnapi command takes them
// too: cmd.Execute(version, commit, date, registrations...).
var registrations = []scan.Registration{{Check: debugHeaderCheck, Targets: scan.KindAPI}}

func run(ctx context.Context, target string) (*reportx.Report, error) {
	client := request.NewClient(request.NewClientOptions{})
	op, err := operation.NewOperation(http.MethodGet, target, nil, client)
	if err != nil {
		return nil, err
	}

	s, err := scan.NewScan(harnessx.New(), operation.Operations{op}, &scan.ScanOptions{
		Title:        "Example Scan",
		Registry:     checks.NewRegistry(registrations...),
		IncludeScans: []string{"example", "misconfiguration.http_headers"},
	})
	if err != nil {
		return nil, err
	}

	report, _, err := scenario.AddChecks(s, scan.KindREST).Execute(ctx, nil)
	return report, err
}

func printFindings(w io.Writer, report *reportx.Report) {
	for _, f := range report.Findings {
		if f.Status == reportx.StatusActive {
			_, _ = fmt.Fprintf(w, "%s\t%s\t%s\n", f.Severity, f.ID, f.Title)
		}
	}
}

func main() {
	if len(os.Args) != 2 {
		log.Fatal("usage: library <url>")
	}
	report, err := run(context.Background(), os.Args[1])
	if err != nil {
		log.Fatal(err)
	}
	printFindings(os.Stdout, report)
}
