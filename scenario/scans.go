package scenario

import (
	"github.com/cerberauth/vulnapi/scan"
	"github.com/cerberauth/vulnapi/scan/checks"
)

// AddChecks adds to s the checks of its registry, by default the ones of
// vulnapi, which take part in the scans of kind.
func AddChecks(s *scan.Scan, kind scan.TargetKind) *scan.Scan {
	registry := s.Registry
	if registry == nil {
		registry = checks.NewRegistry()
	}
	for _, registration := range registry.Select(kind) {
		s.Add(registration)
	}
	return s
}

// WithAllCommonScans adds the checks every API scan runs.
func WithAllCommonScans(s *scan.Scan) *scan.Scan {
	return AddChecks(s, scan.KindREST)
}
