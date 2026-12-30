package replay

import (
	"slices"
	"strings"
)

// administrators are the usual names of the roles allowed to call everything.
// Roles are free text, so the order of any other two is unknown.
var administrators = []string{"admin", "administrator", "superadmin", "super-admin", "super_admin", "superuser", "root", "owner"}

func isAdministrator(role string) bool {
	return slices.Contains(administrators, strings.ToLower(strings.TrimSpace(role)))
}

// morePrivileged reports whether role is known to be allowed more than
// primary: an administrator compared to another declared role.
func morePrivileged(role string, primary string) bool {
	return primary != "" && isAdministrator(role) && !isAdministrator(primary)
}
