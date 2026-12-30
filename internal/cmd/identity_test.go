package cmd_test

import (
	"testing"

	internalCmd "github.com/cerberauth/vulnapi/internal/cmd"
	"github.com/cerberauth/vulnapi/scan"
	"github.com/spf13/cobra"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestApplyIdentityFlags(t *testing.T) {
	for name, tt := range map[string]struct {
		args []string
		want map[string]string
	}{
		"none":               {nil, nil},
		"token":              {[]string{"--auth-b", "token=="}, map[string]string{"*": "token=="}},
		"per scheme":         {[]string{"--auth-b", "bearerAuth=b", "--auth-b", "apiKey=k"}, map[string]string{"bearerAuth": "b", "apiKey": "k"}},
		"unknown scheme key": {[]string{"--auth-b", "other=b"}, map[string]string{"*": "other=b"}},
	} {
		t.Run(name, func(t *testing.T) {
			cmd := &cobra.Command{}
			internalCmd.AddIdentityFlags(cmd)
			require.NoError(t, cmd.ParseFlags(append(tt.args, "--object-id", "id=1")))
			options := &scan.ScanOptions{}

			internalCmd.ApplyIdentityFlags(cmd, []string{"bearerAuth", "apiKey"}, options)

			assert.Equal(t, map[string]string{"id": "1"}, options.ObjectIDs)
			if tt.want == nil {
				assert.Empty(t, options.Identities)
				return
			}
			require.Len(t, options.Identities, 1)
			assert.Equal(t, tt.want, options.Identities[0].Values)
		})
	}
}
