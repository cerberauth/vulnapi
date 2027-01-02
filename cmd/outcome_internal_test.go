package cmd

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestScansAreMarkedAsGivingAVerdict(t *testing.T) {
	root := NewRootCmd("test", "none", "today")

	for _, c := range []struct {
		args   []string
		marked bool
	}{
		{[]string{"scan", "curl"}, true},
		{[]string{"scan", "openapi"}, true},
		{[]string{"scan", "graphql"}, true},
		{[]string{"discover", "api"}, true},
		{[]string{"discover", "domain"}, true},
		{[]string{"serve"}, false},
	} {
		command, _, err := root.Find(c.args)
		require.NoError(t, err)

		assert.Equal(t, c.marked, len(command.Annotations) > 0 && command.Annotations["argvio.verdict"] == "1", c.args)
	}
}
