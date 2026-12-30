package cmd

import (
	"github.com/cerberauth/vulnapi/scan"
	"github.com/spf13/cobra"
)

// AddIntrusiveFlags registers the flags of the checks sending crafted input
// into parameters.
func AddIntrusiveFlags(cmd *cobra.Command) {
	cmd.Flags().Bool("allow-intrusive", false, "Run the checks sending crafted input into parameters (injection). Only use on systems you are authorised to test")
	cmd.Flags().Int("intrusive-budget", scan.DefaultIntrusiveBudget, "Maximum number of requests the intrusive checks may send")
	cmd.Flags().Int("intrusive-operation-budget", scan.DefaultIntrusiveOperationBudget, "Maximum number of requests the intrusive checks may send per operation")
}

// ApplyIntrusiveFlags sets the flags of AddIntrusiveFlags on options.
func ApplyIntrusiveFlags(cmd *cobra.Command, options *scan.ScanOptions) {
	options.AllowIntrusive, _ = cmd.Flags().GetBool("allow-intrusive")
	options.IntrusiveBudget, _ = cmd.Flags().GetInt("intrusive-budget")
	options.IntrusiveOperationBudget, _ = cmd.Flags().GetInt("intrusive-operation-budget")
}
