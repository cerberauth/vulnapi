// Package sql checks for error-based and boolean-based SQL injection.
package sql

import (
	"bytes"
	"context"
	_ "embed"
	"net/http"
	"strconv"

	"github.com/cerberauth/reportx"
	"github.com/cerberauth/vulnapi/finding"
	"github.com/cerberauth/vulnapi/findings"
	"github.com/cerberauth/vulnapi/openapi"
	"github.com/cerberauth/vulnapi/scan"
	"github.com/cerberauth/vulnapi/scan/injection"
)

//go:embed check.yaml
var checkYAML []byte

var Def = findings.Catalog.MustParseCheckDefYAML("sql", checkYAML)

var errorSignatures = injection.MustLoadSignatures("injection-sql-errors.txt")

var Check = injection.NewCheck(Def, injection.Technique{Locations: injection.Parameters, Probe: probe})

var errorProbe = injection.SignatureProbe(errorSignatures, "'")

// condition is a pair of payloads differing only by the truth of a condition.
// The neutral one answers like the unmodified request, the other one does not.
type condition struct {
	neutral, altering string
}

func probe(ctx context.Context, session *injection.Session, point openapi.InjectionPoint) (*finding.Attempt, string, error) {
	attempt, payload, err := errorProbe(ctx, session, point)
	if err != nil || attempt != nil {
		// a database error shows the quote reached the query, not that it
		// can be exploited
		session.SetConfidence(reportx.ConfidenceFirm)
		return attempt, payload, err
	}

	// "and true" returns what the value alone does, "and false" returns less.
	// Never "or": in an UPDATE or a DELETE it would select every row
	conditions := []condition{{neutral: "' AND '1'='1", altering: "' AND '1'='2"}}
	if _, err := strconv.ParseFloat(point.Value, 64); err == nil {
		conditions = append(conditions, condition{neutral: " AND 1=1", altering: " AND 1=2"})
	}
	for _, c := range conditions {
		neutral, err := session.Send(ctx, point, point.Value+c.neutral)
		if err != nil {
			return nil, "", err
		}
		if !succeeded(neutral) || !same(session.Baseline, neutral) {
			continue
		}
		value := point.Value + c.altering
		altered, err := session.Send(ctx, point, value)
		if err != nil {
			return nil, "", err
		}
		if !succeeded(altered) || same(neutral, altered) {
			continue
		}
		// a response changing on its own would differ too
		again, err := session.Send(ctx, point, value)
		if err != nil {
			return nil, "", err
		}
		if same(altered, again) {
			// the pair is the proof: the neutral condition answers like the
			// unmodified request, the altering one does not
			session.SetConfidence("")
			return altered, value, nil
		}
	}
	return nil, "", nil
}

func succeeded(attempt *finding.Attempt) bool {
	status := attempt.Response.GetStatusCode()
	return status >= http.StatusOK && status < http.StatusMultipleChoices
}

func same(a, b *finding.Attempt) bool {
	return a.Response.GetStatusCode() == b.Response.GetStatusCode() &&
		bytes.Equal(a.Response.GetBody().Bytes(), b.Response.GetBody().Bytes())
}

// Registrations declares the check to the scans.
var Registrations = []scan.Registration{{Check: Check, Targets: scan.KindAPI}}
