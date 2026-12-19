package cmd

import (
	"github.com/cerberauth/x/cobrax/catalog"
	"github.com/spf13/cobra"

	"github.com/cerberauth/vulnapi/scenario"
)

func newCatalogCmd() *cobra.Command {
	engine, err := scenario.NewCatalogEngine()
	if err != nil {
		panic(err)
	}
	return catalog.NewCommand(catalog.New(name, engine))
}
