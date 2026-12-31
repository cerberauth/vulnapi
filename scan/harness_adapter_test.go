package scan

import (
	"testing"

	"github.com/cerberauth/harnessx"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestHarnessxReporter_ObservationsBecomeFindings(t *testing.T) {
	a := &harnessxReporter{checks: map[harnessx.CheckID]harnessx.Check{
		"jwt.alg_none": {ID: "jwt.alg_none", Name: "Alg None", Findings: []harnessx.Finding{{ID: "jwt-alg-none", CVSSScore: 9.3}}},
	}}
	a.OnScanStart(harnessx.Target{URL: "http://localhost"}, 1)

	a.OnCheckComplete(harnessx.Result{CheckID: "jwt.alg_none", ResourceID: "op", Observations: []harnessx.Observation{
		{Evidence: "token-none"},
		{Evidence: "token-NONE"},
	}})
	a.OnCheckComplete(harnessx.Result{CheckID: "jwt.alg_none", ResourceID: "other"})

	require.Len(t, a.findings, 1)
	assert.Equal(t, "jwt.alg_none", a.findings[0].ID)
	assert.Equal(t, "token-none", a.findings[0].Parameter)
	assert.Equal(t, 9.3, a.findings[0].CVSS40Score)
	assert.Equal(t, "jwt-alg-none", a.findings[0].Extra["finding_id"])
}

func TestCountFindings_Observations(t *testing.T) {
	n, ok := (&Scan{}).countFindings(harnessx.Result{Observations: []harnessx.Observation{{}, {}}})
	assert.True(t, ok)
	assert.Equal(t, 1, n)

	_, ok = (&Scan{}).countFindings(harnessx.Result{})
	assert.False(t, ok)
}

func TestCountFindings_IgnoresInformationalObservations(t *testing.T) {
	_, ok := (&Scan{}).countFindings(harnessx.Result{Observations: []harnessx.Observation{{Informational: true}}})
	assert.False(t, ok)
}

func TestCountFindings_IgnoresPlumbingChecks(t *testing.T) {
	s := &Scan{internal: map[harnessx.CheckID]bool{"plumbing": true}}

	n, ok := s.countFindings(harnessx.Result{CheckID: "plumbing", Observations: []harnessx.Observation{{}}})

	assert.True(t, ok)
	assert.Zero(t, n)
}
