package cmd

import (
	"slices"
	"strings"

	"github.com/cerberauth/vulnapi/scan"
	"github.com/spf13/cobra"
)

// AuthBIdentity names the identity given with --auth-b.
const AuthBIdentity = "auth-b"

// AddIdentityFlags registers the flags of the authorization replay checks.
func AddIdentityFlags(cmd *cobra.Command) {
	cmd.Flags().StringArray("auth-b", nil, "Credential of a second identity replaying the requests: a token, or scheme=value (repeatable)")
	cmd.Flags().StringToString("object-id", nil, "Identifier of an object the first identity owns, as parameter=value (repeatable)")
}

// ApplyIdentityFlags adds the identity of --auth-b and the objects of
// --object-id to options. schemes are the security scheme names a value can be
// given for.
func ApplyIdentityFlags(cmd *cobra.Command, schemes []string, options *scan.ScanOptions) {
	options.ObjectIDs, _ = cmd.Flags().GetStringToString("object-id")

	values := map[string]string{}
	entries, _ := cmd.Flags().GetStringArray("auth-b")
	for _, entry := range entries {
		// a token may hold "=", so only a known scheme name is read as a key
		if name, value, ok := strings.Cut(entry, "="); ok && slices.Contains(schemes, name) {
			values[name] = value
		} else if entry != "" {
			values[scan.AllSchemes] = entry
		}
	}
	if len(values) > 0 {
		options.Identities = append(options.Identities, scan.Identity{Name: AuthBIdentity, Values: values})
	}
}
