package scan_test

import (
	"testing"

	"github.com/cerberauth/vulnapi/scan"
	"github.com/stretchr/testify/assert"
)

func TestIdentity_Value(t *testing.T) {
	identity := scan.Identity{Values: map[string]string{"apiKey": "key", scan.AllSchemes: "token"}}

	specific, ok := identity.Value("apiKey")
	assert.True(t, ok)
	assert.Equal(t, "key", specific)

	fallback, ok := identity.Value("bearerAuth")
	assert.True(t, ok)
	assert.Equal(t, "token", fallback)

	_, ok = scan.Identity{}.Value("bearerAuth")
	assert.False(t, ok)
}
