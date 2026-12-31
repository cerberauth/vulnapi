package cmd

import (
	"bytes"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestVersionCmd(t *testing.T) {
	for format, expected := range map[string]string{
		"text": "1.0.0 (commit=abc, built=today)\n",
		"json": `{"commit":"abc","date":"today","version":"1.0.0"}` + "\n",
	} {
		var out bytes.Buffer
		cmd := newVersionCmd("1.0.0", "abc", "today")
		cmd.SetOut(&out)
		cmd.SetArgs([]string{"--format", format})

		require.NoError(t, cmd.Execute())
		assert.Equal(t, expected, out.String())
	}

	cmd := newVersionCmd("1.0.0", "abc", "today")
	cmd.SetArgs([]string{"--format", "xml"})
	cmd.SetErr(&bytes.Buffer{})
	cmd.SetOut(&bytes.Buffer{})
	assert.Error(t, cmd.Execute())
}

func TestExitCodeOfFailedCommands(t *testing.T) {
	root := NewRootCmd("test", "test", "test")

	assert.Equal(t, 2, exitCode(root, []string{"scan", "curl", "http://localhost"}))
	assert.Equal(t, 2, exitCode(root, []string{"discover", "api", "--unknown"}))
	assert.Equal(t, 1, exitCode(root, []string{"config", "validate"}))
	assert.Equal(t, 1, exitCode(root, []string{"nope"}))
}
