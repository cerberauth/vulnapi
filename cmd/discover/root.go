package discover

import (
	"github.com/cerberauth/vulnapi/scan"
	"github.com/cerberauth/vulnapi/scan/checks"
	"github.com/spf13/cobra"
)

// NewDiscoverCmd returns the command, running the checks of vulnapi and of extensions.
func NewDiscoverCmd(extensions ...scan.Registration) (discoverCmd *cobra.Command) {
	discoverCmd = &cobra.Command{
		Use:   "discover [type]",
		Short: "Discover APIs, API endpoints and server information",
	}

	registry := checks.NewRegistry(extensions...)
	discoverCmd.AddCommand(NewDomainCmd(registry))
	discoverCmd.AddCommand(NewAPICmd(registry))

	return discoverCmd
}
