package finding

import (
	"bytes"
	"cmp"

	"github.com/cerberauth/harnessx"
	"github.com/cerberauth/reportx"
)

// ConfidenceOf is the confidence of a finding built from the observations of
// an embedded check: the highest of theirs. An observation without one counts
// as fallback, the confidence of the check reporting the finding.
func ConfidenceOf(observations []harnessx.Observation, fallback string) reportx.Confidence {
	var highest harnessx.Confidence
	for i, o := range observations {
		c := cmp.Or(o.Confidence, harnessx.Confidence(fallback))
		if i == 0 || !highest.AtLeast(c) {
			highest = c
		}
	}
	return reportx.Confidence(highest)
}

// EchoConfidence is tentative unless the response to attempt, a TRACE or TRACK
// request, echoes it: many applications answer 200 to any method.
func EchoConfidence(attempt *Attempt, method string) reportx.Confidence {
	if attempt != nil && attempt.Response != nil && bytes.Contains(attempt.Response.GetBody().Bytes(), []byte(method+" /")) {
		return ""
	}
	return reportx.ConfidenceTentative
}
