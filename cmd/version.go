package cmd

import (
	"encoding/json"
	"fmt"

	"github.com/spf13/cobra"
)

func newVersionCmd(version, commit, date string) *cobra.Command {
	var format string
	versionCmd := &cobra.Command{
		Use:   "version",
		Short: "Print the version number of this application",
		Long:  "Print the version, commit and build date of this application",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			switch format {
			case "text":
				fmt.Fprintln(cmd.OutOrStdout(), version+" (commit="+commit+", built="+date+")")
				return nil
			case "json":
				return json.NewEncoder(cmd.OutOrStdout()).Encode(map[string]string{"version": version, "commit": commit, "date": date})
			default:
				return fmt.Errorf("--format must be one of: text, json")
			}
		},
	}
	versionCmd.Flags().StringVar(&format, "format", "text", "Output format: text or json")
	return versionCmd
}
