package finding_test

import (
	"bytes"
	"testing"

	"github.com/cerberauth/harnessx"
	"github.com/cerberauth/reportx"
	"github.com/cerberauth/vulnapi/finding"
	"github.com/stretchr/testify/assert"
)

func TestConfidenceOf(t *testing.T) {
	observations := func(confidences ...harnessx.Confidence) []harnessx.Observation {
		out := make([]harnessx.Observation, len(confidences))
		for i, c := range confidences {
			out[i].Confidence = c
		}
		return out
	}
	assert.Equal(t, reportx.ConfidenceFirm, finding.ConfidenceOf(observations(""), "firm"))
	assert.Equal(t, reportx.ConfidenceConfirmed, finding.ConfidenceOf(observations("", "confirmed"), "firm"))
	assert.Equal(t, reportx.ConfidenceConfirmed, finding.ConfidenceOf(observations("firm", ""), "confirmed"))
	assert.Equal(t, reportx.ConfidenceTentative, finding.ConfidenceOf(observations("tentative", "tentative"), "confirmed"))
	assert.Empty(t, finding.ConfidenceOf(nil, "confirmed"))
}

func TestEchoConfidence(t *testing.T) {
	attempt := func(body string) *finding.Attempt {
		return &finding.Attempt{Response: &finding.Response{Body: bytes.NewBufferString(body)}}
	}
	assert.Empty(t, finding.EchoConfidence(attempt("TRACE /users HTTP/1.1"), "TRACE"))
	assert.Equal(t, reportx.ConfidenceTentative, finding.EchoConfidence(attempt("<html></html>"), "TRACE"))
	assert.Equal(t, reportx.ConfidenceTentative, finding.EchoConfidence(nil, "TRACK"))
}
