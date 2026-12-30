package scan_test

import (
	"context"
	"net/http"
	"testing"

	"github.com/cerberauth/harnessx"
	"github.com/cerberauth/vulnapi/internal/finding"
	"github.com/cerberauth/vulnapi/internal/operation"
	"github.com/cerberauth/vulnapi/scan"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestScan_InformationalFindingScoresZero(t *testing.T) {
	op := operation.MustNewOperation(http.MethodGet, "http://localhost:8080/", nil, nil)
	s, err := scan.NewScan(harnessx.New(), operation.Operations{op}, &scan.ScanOptions{})
	require.NoError(t, err)
	s.AddCheck(harnessx.Check{
		ID:       "test.informational",
		Name:     "Informational",
		Scope:    harnessx.ScopePerResource,
		Findings: []harnessx.Finding{{ID: "test", CVSSScore: 5.1, CVSSVector: "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:A/VC:N/VI:L/VA:N/SC:N/SI:N/SA:N"}},
		RunResource: func(context.Context, harnessx.Target, harnessx.Resource, harnessx.ResultStore) (harnessx.Result, error) {
			return harnessx.DataResult(&finding.Finding{Informational: true}), nil
		},
	})

	report, _, err := s.Execute(t.Context(), nil)

	require.NoError(t, err)
	require.Len(t, report.Findings, 1)
	assert.Zero(t, report.Findings[0].CVSS40Score)
}

func TestScan_InternalChecksOnlyRunAsDependencies(t *testing.T) {
	op := operation.MustNewOperation(http.MethodGet, "http://localhost:8080/", nil, nil)
	s, err := scan.NewScan(harnessx.New(), operation.Operations{op}, &scan.ScanOptions{ExcludeScans: []string{"test.excluded"}})
	require.NoError(t, err)

	var ran []harnessx.CheckID
	check := func(id harnessx.CheckID, internal bool, dependsOn ...harnessx.CheckID) harnessx.Check {
		return harnessx.Check{
			ID:        id,
			Internal:  internal,
			DependsOn: dependsOn,
			Run: func(context.Context, harnessx.Target, harnessx.ResultStore) (harnessx.Result, error) {
				ran = append(ran, id)
				return harnessx.Result{}, nil
			},
		}
	}
	s.AddCheck(check("test.plumbing", true)).AddCheck(check("test.excluded", false, "test.plumbing"))

	_, _, err = s.Execute(t.Context(), nil)

	require.NoError(t, err)
	assert.Empty(t, ran)
}
