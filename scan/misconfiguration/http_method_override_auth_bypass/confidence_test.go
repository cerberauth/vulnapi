package httpmethodoverrideauthbypass

import (
	"net/http"
	"testing"

	"github.com/cerberauth/reportx"
	"github.com/cerberauth/vulnapi/finding"
	"github.com/stretchr/testify/assert"
)

func TestOverrideConfidence(t *testing.T) {
	assert.Empty(t, overrideConfidence(&finding.Response{StatusCode: http.StatusOK}))
	assert.Equal(t, reportx.ConfidenceTentative, overrideConfidence(&finding.Response{StatusCode: http.StatusFound}))
}
