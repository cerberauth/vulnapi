package cmd

import (
	"bytes"
	"testing"

	"github.com/cerberauth/vulnapi/scan/checks"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestCatalogCmd(t *testing.T) {
	cmd := newCatalogCmd(checks.NewRegistry())
	var out bytes.Buffer
	cmd.SetOut(&out)
	cmd.SetArgs([]string{"show", "jwt-alg-none"})
	require.NoError(t, cmd.Execute())
	assert.Contains(t, out.String(), "jwt.alg_none")
}
