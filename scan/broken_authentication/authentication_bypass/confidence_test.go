package authenticationbypass

import (
	"net/http"
	"testing"

	"github.com/cerberauth/reportx"
	"github.com/cerberauth/vulnapi/finding"
	"github.com/stretchr/testify/assert"
)

func TestBypassConfidence(t *testing.T) {
	response := func(status int) *finding.Response { return &finding.Response{StatusCode: status} }
	ok := response(http.StatusOK)

	assert.Empty(t, bypassConfidence(ok, ok))
	assert.Equal(t, reportx.ConfidenceFirm, bypassConfidence(ok, nil))
	assert.Equal(t, reportx.ConfidenceFirm, bypassConfidence(ok, response(http.StatusUnauthorized)))
	assert.Equal(t, reportx.ConfidenceTentative, bypassConfidence(response(http.StatusTooManyRequests), ok))
}
