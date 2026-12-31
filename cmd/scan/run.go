package scan

import (
	"errors"

	internalCmd "github.com/cerberauth/vulnapi/internal/cmd"
	"github.com/cerberauth/x/telemetryx"
	"github.com/spf13/cobra"
)

// targetArg returns the positional argument, or the target of the
// configuration file when there is none.
func targetArg(args []string, fromConfig string, kind string) (string, error) {
	if len(args) > 0 {
		return args[0], nil
	}
	if fromConfig != "" {
		return fromConfig, nil
	}
	return "", telemetryx.Reason(errors.New("a "+kind+" target is required, as an argument or in the configuration file"), "missing-target")
}

func resolveOptions(cmd *cobra.Command, options *internalCmd.Options) error {
	if err := options.Resolve(cmd); err != nil {
		return telemetryx.Reason(err, "invalid-configuration")
	}
	options.ExitOnFindings = true
	return nil
}
