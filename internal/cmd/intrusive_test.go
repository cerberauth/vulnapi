package cmd_test

import (
	"testing"

	internalCmd "github.com/cerberauth/vulnapi/internal/cmd"
	"github.com/cerberauth/vulnapi/scan"
	"github.com/spf13/cobra"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestApplyIntrusiveFlags(t *testing.T) {
	cmd := &cobra.Command{}
	internalCmd.AddIntrusiveFlags(cmd)
	require.NoError(t, cmd.ParseFlags(nil))
	options := &scan.ScanOptions{}

	internalCmd.ApplyIntrusiveFlags(cmd, options)
	assert.False(t, options.AllowIntrusive)
	assert.Equal(t, scan.DefaultIntrusiveBudget, options.IntrusiveBudget)

	require.NoError(t, cmd.ParseFlags([]string{"--allow-intrusive", "--intrusive-budget", "10", "--intrusive-operation-budget", "5"}))
	internalCmd.ApplyIntrusiveFlags(cmd, options)
	assert.True(t, options.AllowIntrusive)
	assert.Equal(t, 10, options.IntrusiveBudget)
	assert.Equal(t, 5, options.IntrusiveOperationBudget)
}
