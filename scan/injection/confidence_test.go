package injection

import (
	"testing"

	"github.com/cerberauth/reportx"
	"github.com/stretchr/testify/assert"
)

func TestSessionSetConfidence(t *testing.T) {
	session := &Session{}
	session.SetConfidence(reportx.ConfidenceFirm)
	assert.Equal(t, reportx.ConfidenceFirm, session.confidence)
}
