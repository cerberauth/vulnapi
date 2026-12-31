package scenario

import (
	"testing"

	"github.com/cerberauth/harnessx"
	"github.com/cerberauth/vulnapi/scan/checks"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestNewCatalogEngine(t *testing.T) {
	engine, err := NewCatalogEngine(checks.NewRegistry())
	require.NoError(t, err)

	listed := map[harnessx.CheckID]bool{}
	for _, check := range engine.Checks() {
		if !check.Internal {
			assert.NotEmpty(t, check.Findings, check.ID)
			listed[check.ID] = true
		}
	}
	for id := range allChecks(t) {
		assert.True(t, listed[id], "%s is missing from the catalog", id)
	}
	assert.False(t, listed["misconfiguration.http_headers_fetch"])
}
