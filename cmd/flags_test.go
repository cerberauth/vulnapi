package cmd_test

import (
	"testing"

	"github.com/cerberauth/vulnapi/cmd"
	internalCmd "github.com/cerberauth/vulnapi/internal/cmd"
	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
	"github.com/stretchr/testify/require"
)

func TestScanCommandsShareTheSameFlags(t *testing.T) {
	reference := &cobra.Command{}
	internalCmd.RegisterFlags(reference)
	root := cmd.NewRootCmd("test", "test", "test")

	for _, path := range [][]string{{"scan", "curl"}, {"scan", "openapi"}, {"scan", "graphql"}, {"discover", "api"}, {"discover", "domain"}} {
		command, _, err := root.Find(path)
		require.NoError(t, err)

		reference.Flags().VisitAll(func(flag *pflag.Flag) {
			// scan curl and graphql already have the --output flag of curl
			if flag.Name == "output" {
				return
			}
			t.Run(command.CommandPath()+" --"+flag.Name, func(t *testing.T) {
				actual := command.Flags().Lookup(flag.Name)
				require.NotNil(t, actual)
				require.Equal(t, flag.DefValue, actual.DefValue)
				require.Equal(t, flag.Usage, actual.Usage)
			})
		})
	}
}
