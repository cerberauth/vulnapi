package cmd_test

import (
	"io"
	"os"
	"strings"
	"testing"

	"github.com/cerberauth/vulnapi/internal/cmd"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestNewProgressBarWritesToStderrAndEndsItsLine(t *testing.T) {
	file, err := os.CreateTemp(t.TempDir(), "progressbar-stderr-*")
	require.NoError(t, err)
	defer file.Close()
	originalStderr := os.Stderr
	os.Stderr = file
	defer func() { os.Stderr = originalStderr }()

	bar := cmd.NewProgressBar(1)
	require.NoError(t, bar.Add(1))
	os.Stderr = originalStderr
	require.NoError(t, file.Sync())
	_, err = file.Seek(0, io.SeekStart)
	require.NoError(t, err)

	output, err := io.ReadAll(file)
	require.NoError(t, err)
	assert.NotEmpty(t, output)
	assert.True(t, strings.HasSuffix(string(output), "\n"), "progress output should leave the status banner on its own line")
}
