package checks_test

import (
	"testing"

	"github.com/cerberauth/vulnapi/scan/checks"
)

func TestEveryCheckReportingFindingsHasAConfidence(t *testing.T) {
	for _, registration := range checks.NewRegistry().All() {
		c := registration.Check
		if !c.Internal && len(c.Findings) > 0 && c.Confidence == "" {
			t.Errorf("%s has no default confidence", c.ID)
		}
	}
}
