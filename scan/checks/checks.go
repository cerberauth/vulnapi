// Package checks gathers the checks of vulnapi. The packages under scan with a
// Registrations variable are found by go generate.
package checks

import "github.com/cerberauth/vulnapi/scan"

//go:generate go run gen.go

// NewRegistry returns a registry with the checks of vulnapi and extensions.
func NewRegistry(extensions ...scan.Registration) *scan.Registry {
	return scan.NewRegistry(append(builtin(), extensions...)...)
}
