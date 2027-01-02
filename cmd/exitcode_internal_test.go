package cmd

import (
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	internalCmd "github.com/cerberauth/vulnapi/internal/cmd"
)

func TestCommandExitCode(t *testing.T) {
	root := NewRootCmd("test", "none", "today")

	for _, c := range []struct {
		args []string
		code int
	}{
		{[]string{"scan", "curl"}, internalCmd.ExitFailure},
		{[]string{"discover", "api"}, internalCmd.ExitFailure},
		{[]string{"serve"}, 1},
	} {
		command, _, err := root.Find(c.args)
		require.NoError(t, err)

		assert.Equal(t, c.code, commandExitCode(command, errors.New("failed")), c.args)
		assert.Equal(t, c.code, exitCode(root, c.args), c.args)
	}
}
