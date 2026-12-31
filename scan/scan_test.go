package scan_test

import (
	"context"
	"errors"
	"net/http"
	"testing"

	"github.com/cerberauth/harnessx"
	"github.com/cerberauth/reportx"
	"github.com/cerberauth/reportx/enrich"
	"github.com/cerberauth/reportx/evidence"
	"github.com/cerberauth/vulnapi/internal/auth"
	"github.com/cerberauth/vulnapi/internal/finding"
	"github.com/cerberauth/vulnapi/internal/operation"
	"github.com/cerberauth/vulnapi/scan"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestNewScanWithNoOperations(t *testing.T) {
	_, err := scan.NewScan(harnessx.New(), operation.Operations{}, nil)

	require.Error(t, err)
}

func TestNewScan(t *testing.T) {
	op := operation.MustNewOperation(http.MethodGet, "http://localhost:8080/", nil, nil)
	operations := operation.Operations{op}

	s, err := scan.NewScan(harnessx.New(), operations, nil)

	require.NoError(t, err)
	assert.Equal(t, operations, s.Operations)
	assert.Equal(t, []scan.OperationScan{}, s.GetOperationsScans())
}

func TestNewScanWithOptions(t *testing.T) {
	op := operation.MustNewOperation(http.MethodGet, "http://localhost:8080/", nil, nil)
	operations := operation.Operations{op}
	opts := &scan.ScanOptions{
		Title: "custom title",
	}

	s, err := scan.NewScan(harnessx.New(), operations, opts)

	require.NoError(t, err)
	assert.Equal(t, operations, s.Operations)
	assert.Equal(t, "custom title", s.Title)
	assert.Equal(t, []scan.OperationScan{}, s.GetOperationsScans())
}

func TestScanGetOperationsScansWhenEmpty(t *testing.T) {
	op := operation.MustNewOperation(http.MethodGet, "http://localhost:8080/", nil, nil)
	operations := operation.Operations{op}
	s, _ := scan.NewScan(harnessx.New(), operations, nil)

	operationsScans := s.GetOperationsScans()

	assert.Equal(t, s.GetOperationsScans(), operationsScans)
}

func TestScanGetOperationsScans(t *testing.T) {
	op := operation.MustNewOperation(http.MethodGet, "http://localhost:8080/", nil, nil)
	operations := operation.Operations{op}
	s, _ := scan.NewScan(harnessx.New(), operations, nil)
	s.AddCheck(harnessx.Check{
		ID:    "test-handler",
		Scope: harnessx.ScopePerResource,
		RunResource: func(_ context.Context, _ harnessx.Target, _ harnessx.Resource, _ harnessx.ResultStore) (harnessx.Result, error) {
			return harnessx.Result{Data: &finding.Finding{Parameter: "test-finding"}}, nil
		},
	})

	operationsScans := s.GetOperationsScans()

	assert.Equal(t, 1, len(operationsScans))
}

func TestScanExecuteWithNoHandlers(t *testing.T) {
	op := operation.MustNewOperation(http.MethodGet, "http://localhost:8080/", nil, nil)
	operations := operation.Operations{op}
	s, _ := scan.NewScan(harnessx.New(), operations, nil)

	report, errs, err := s.Execute(context.TODO(), nil)

	require.NoError(t, err)
	assert.Empty(t, errs)
	assert.Equal(t, 0, len(report.Findings))
}

func TestScanExecuteWithHandler(t *testing.T) {
	op := operation.MustNewOperation(http.MethodGet, "http://localhost:8080/", nil, nil)
	operations := operation.Operations{op}
	s, _ := scan.NewScan(harnessx.New(), operations, nil)
	s.AddCheck(harnessx.Check{
		ID:    "test-handler",
		Scope: harnessx.ScopePerResource,
		RunResource: func(_ context.Context, _ harnessx.Target, _ harnessx.Resource, _ harnessx.ResultStore) (harnessx.Result, error) {
			return harnessx.Result{Data: &finding.Finding{Parameter: "test-finding"}}, nil
		},
	})

	report, errs, err := s.Execute(context.TODO(), nil)

	require.NoError(t, err)
	assert.Empty(t, errs)
	assert.Equal(t, 1, len(report.Findings))
	assert.Equal(t, "test-finding", report.Findings[0].Parameter)
}

func TestScanExecuteWithIncludeScans(t *testing.T) {
	op := operation.MustNewOperation(http.MethodGet, "http://localhost:8080/", nil, nil)
	operations := operation.Operations{op}
	s, _ := scan.NewScan(harnessx.New(), operations, &scan.ScanOptions{
		IncludeScans: []string{"test-handler"},
	})
	s.AddCheck(harnessx.Check{
		ID:    "test-handler",
		Scope: harnessx.ScopePerResource,
		RunResource: func(_ context.Context, _ harnessx.Target, _ harnessx.Resource, _ harnessx.ResultStore) (harnessx.Result, error) {
			return harnessx.Result{Data: &finding.Finding{Parameter: "test-finding"}}, nil
		},
	})

	report, errs, err := s.Execute(context.TODO(), nil)

	require.NoError(t, err)
	assert.Empty(t, errs)
	assert.Equal(t, 1, len(report.Findings))
	assert.Equal(t, "test-finding", report.Findings[0].Parameter)
}

func TestScanExecuteWithEmptyStringIncludeScans(t *testing.T) {
	op := operation.MustNewOperation(http.MethodGet, "http://localhost:8080/", nil, nil)
	operations := operation.Operations{op}
	s, _ := scan.NewScan(harnessx.New(), operations, &scan.ScanOptions{
		IncludeScans: []string{""},
	})
	s.AddCheck(harnessx.Check{
		ID:    "test-handler",
		Scope: harnessx.ScopePerResource,
		RunResource: func(_ context.Context, _ harnessx.Target, _ harnessx.Resource, _ harnessx.ResultStore) (harnessx.Result, error) {
			return harnessx.Result{Data: &finding.Finding{Parameter: "test-finding"}}, nil
		},
	})

	report, errs, err := s.Execute(context.TODO(), nil)

	require.NoError(t, err)
	assert.Empty(t, errs)
	assert.Equal(t, 1, len(report.Findings))
	assert.Equal(t, "test-finding", report.Findings[0].Parameter)
}

func TestScanExecuteWithMatchStringIncludeScans(t *testing.T) {
	op := operation.MustNewOperation(http.MethodGet, "http://localhost:8080/", nil, nil)
	operations := operation.Operations{op}
	s, _ := scan.NewScan(harnessx.New(), operations, &scan.ScanOptions{
		IncludeScans: []string{"category.*"},
	})
	s.AddCheck(harnessx.Check{
		ID:    "category.test-handler",
		Scope: harnessx.ScopePerResource,
		RunResource: func(_ context.Context, _ harnessx.Target, _ harnessx.Resource, _ harnessx.ResultStore) (harnessx.Result, error) {
			return harnessx.Result{Data: &finding.Finding{Parameter: "test-finding"}}, nil
		},
	})

	report, errs, err := s.Execute(context.TODO(), nil)

	require.NoError(t, err)
	assert.Empty(t, errs)
	assert.Equal(t, 1, len(report.Findings))
	assert.Equal(t, "test-finding", report.Findings[0].Parameter)
}

func TestScanExecuteWithWrongMatchStringIncludeScans(t *testing.T) {
	op := operation.MustNewOperation(http.MethodGet, "http://localhost:8080/", nil, nil)
	operations := operation.Operations{op}
	s, _ := scan.NewScan(harnessx.New(), operations, &scan.ScanOptions{
		IncludeScans: []string{"wrong-category.*"},
	})
	s.AddCheck(harnessx.Check{
		ID:    "category.test-handler",
		Scope: harnessx.ScopePerResource,
		RunResource: func(_ context.Context, _ harnessx.Target, _ harnessx.Resource, _ harnessx.ResultStore) (harnessx.Result, error) {
			return harnessx.Result{Data: &finding.Finding{Parameter: "test-finding"}}, nil
		},
	})

	report, _, err := s.Execute(context.TODO(), nil)

	assert.EqualError(t, err, "no scan matches wrong-category.*")
	assert.Nil(t, report)
}

func TestScanExecuteWithExcludeScans(t *testing.T) {
	op := operation.MustNewOperation(http.MethodGet, "http://localhost:8080/", nil, nil)
	operations := operation.Operations{op}
	s, _ := scan.NewScan(harnessx.New(), operations, &scan.ScanOptions{
		ExcludeScans: []string{"test-handler"},
	})
	s.AddCheck(harnessx.Check{
		ID:    "test-handler",
		Scope: harnessx.ScopePerResource,
		RunResource: func(_ context.Context, _ harnessx.Target, _ harnessx.Resource, _ harnessx.ResultStore) (harnessx.Result, error) {
			return harnessx.Result{Data: &finding.Finding{Parameter: "test-finding"}}, nil
		},
	})

	report, errs, err := s.Execute(context.TODO(), nil)

	require.NoError(t, err)
	assert.Empty(t, errs)
	assert.Equal(t, 0, len(report.Findings))
}

func TestScanExecuteWithMatchStringExcludeScans(t *testing.T) {
	op := operation.MustNewOperation(http.MethodGet, "http://localhost:8080/", nil, nil)
	operations := operation.Operations{op}
	s, _ := scan.NewScan(harnessx.New(), operations, &scan.ScanOptions{
		ExcludeScans: []string{"category.*"},
	})
	s.AddCheck(harnessx.Check{
		ID:    "category.test-handler",
		Scope: harnessx.ScopePerResource,
		RunResource: func(_ context.Context, _ harnessx.Target, _ harnessx.Resource, _ harnessx.ResultStore) (harnessx.Result, error) {
			return harnessx.Result{Data: &finding.Finding{Parameter: "test-finding"}}, nil
		},
	})

	report, errs, err := s.Execute(context.TODO(), nil)

	require.NoError(t, err)
	assert.Empty(t, errs)
	assert.Equal(t, 0, len(report.Findings))
}

func TestScanExecuteWithWrongMatchStringExcludeScans(t *testing.T) {
	op := operation.MustNewOperation(http.MethodGet, "http://localhost:8080/", nil, nil)
	operations := operation.Operations{op}
	s, _ := scan.NewScan(harnessx.New(), operations, &scan.ScanOptions{
		ExcludeScans: []string{"wrong-category.*"},
	})
	s.AddCheck(harnessx.Check{
		ID:    "category.test-handler",
		Scope: harnessx.ScopePerResource,
		RunResource: func(_ context.Context, _ harnessx.Target, _ harnessx.Resource, _ harnessx.ResultStore) (harnessx.Result, error) {
			return harnessx.Result{Data: &finding.Finding{Parameter: "test-finding"}}, nil
		},
	})

	report, errs, err := s.Execute(context.TODO(), nil)

	require.NoError(t, err)
	assert.Empty(t, errs)
	assert.Equal(t, 1, len(report.Findings))
	assert.Equal(t, "test-finding", report.Findings[0].Parameter)
}

func TestScanExecuteWithLegacyAliasExcludeScans(t *testing.T) {
	scan.RegisterLegacyCheckIDAlias("new-handler-id-exclude", "old-handler-id-exclude")

	op := operation.MustNewOperation(http.MethodGet, "http://localhost:8080/", nil, nil)
	operations := operation.Operations{op}
	s, _ := scan.NewScan(harnessx.New(), operations, &scan.ScanOptions{
		ExcludeScans: []string{"old-handler-id-exclude"},
	})
	s.AddCheck(harnessx.Check{
		ID:    "new-handler-id-exclude",
		Scope: harnessx.ScopePerResource,
		RunResource: func(_ context.Context, _ harnessx.Target, _ harnessx.Resource, _ harnessx.ResultStore) (harnessx.Result, error) {
			return harnessx.Result{Data: &finding.Finding{Parameter: "test-finding"}}, nil
		},
	})

	report, errs, err := s.Execute(context.TODO(), nil)

	require.NoError(t, err)
	assert.Empty(t, errs)
	assert.Equal(t, 0, len(report.Findings))
}

func TestScanExecuteWithLegacyAliasIncludeScans(t *testing.T) {
	scan.RegisterLegacyCheckIDAlias("new-handler-id-include", "old-handler-id-include")

	op := operation.MustNewOperation(http.MethodGet, "http://localhost:8080/", nil, nil)
	operations := operation.Operations{op}
	s, _ := scan.NewScan(harnessx.New(), operations, &scan.ScanOptions{
		IncludeScans: []string{"old-handler-id-include"},
	})
	s.AddCheck(harnessx.Check{
		ID:    "new-handler-id-include",
		Scope: harnessx.ScopePerResource,
		RunResource: func(_ context.Context, _ harnessx.Target, _ harnessx.Resource, _ harnessx.ResultStore) (harnessx.Result, error) {
			return harnessx.Result{Data: &finding.Finding{Parameter: "test-finding"}}, nil
		},
	})

	report, errs, err := s.Execute(context.TODO(), nil)

	require.NoError(t, err)
	assert.Empty(t, errs)
	assert.Equal(t, 1, len(report.Findings))
	assert.Equal(t, "test-finding", report.Findings[0].Parameter)
}

// TestScanExecuteWithIncludeScansKeepsDependency guards against a
// dependency-chain break: narrowing --scans to a check that depends on
// another (non-internal) check must still run that dependency, rather than
// failing with harnessx.ErrUnknownDependency.
func TestScanExecuteWithIncludeScansKeepsDependency(t *testing.T) {
	op := operation.MustNewOperation(http.MethodGet, "http://localhost:8080/", nil, nil)
	operations := operation.Operations{op}
	s, _ := scan.NewScan(harnessx.New(), operations, &scan.ScanOptions{
		IncludeScans: []string{"dependent-handler"},
	})
	s.AddCheck(harnessx.Check{
		ID: "dependency-handler",
		Run: func(_ context.Context, _ harnessx.Target, _ harnessx.ResultStore) (harnessx.Result, error) {
			return harnessx.Result{}, nil
		},
	})
	s.AddCheck(harnessx.Check{
		ID:        "dependent-handler",
		DependsOn: []harnessx.CheckID{"dependency-handler"},
		Run: func(_ context.Context, _ harnessx.Target, _ harnessx.ResultStore) (harnessx.Result, error) {
			return harnessx.Result{Data: &finding.Finding{Parameter: "test-finding"}}, nil
		},
	})

	report, errs, err := s.Execute(context.TODO(), nil)

	require.NoError(t, err)
	assert.Empty(t, errs)
	assert.Equal(t, 1, len(report.Findings))
	assert.Equal(t, "test-finding", report.Findings[0].Parameter)
}

// TestScanExecuteWithMinSeverityFiltersLowSeverityChecks guards the new
// severity-based check filtering: a check whose static CVSS score is below
// MinSeverity must not run, while one at or above it does.
func TestScanExecuteWithMinSeverityFiltersLowSeverityChecks(t *testing.T) {
	op := operation.MustNewOperation(http.MethodGet, "http://localhost:8080/", nil, nil)
	operations := operation.Operations{op}
	minSeverity := 5.0
	s, _ := scan.NewScan(harnessx.New(), operations, &scan.ScanOptions{
		MinSeverity: &minSeverity,
	})
	s.AddCheck(harnessx.Check{
		ID:    "low-severity-handler",
		Scope: harnessx.ScopePerResource,
		RunResource: func(_ context.Context, _ harnessx.Target, _ harnessx.Resource, _ harnessx.ResultStore) (harnessx.Result, error) {
			return harnessx.Result{Data: &finding.Finding{Parameter: "low-finding"}}, nil
		},
		Findings: []harnessx.Finding{{ID: "low-severity-handler", CVSSScore: 2.0}},
	})
	s.AddCheck(harnessx.Check{
		ID:    "high-severity-handler",
		Scope: harnessx.ScopePerResource,
		RunResource: func(_ context.Context, _ harnessx.Target, _ harnessx.Resource, _ harnessx.ResultStore) (harnessx.Result, error) {
			return harnessx.Result{Data: &finding.Finding{Parameter: "high-finding"}}, nil
		},
		Findings: []harnessx.Finding{{ID: "high-severity-handler", CVSSScore: 7.0}},
	})

	report, errs, err := s.Execute(context.TODO(), nil)

	require.NoError(t, err)
	assert.Empty(t, errs)
	require.Equal(t, 1, len(report.Findings))
	assert.Equal(t, "high-finding", report.Findings[0].Parameter)
}

// TestScanExecuteWithMinSeverityKeepsLowSeverityDependency guards the
// dependency-chain safety of severity filtering: a high-severity check's
// dependency must still run even though its own score is below MinSeverity.
func TestScanExecuteWithMinSeverityKeepsLowSeverityDependency(t *testing.T) {
	op := operation.MustNewOperation(http.MethodGet, "http://localhost:8080/", nil, nil)
	operations := operation.Operations{op}
	minSeverity := 5.0
	s, _ := scan.NewScan(harnessx.New(), operations, &scan.ScanOptions{
		MinSeverity: &minSeverity,
	})
	s.AddCheck(harnessx.Check{
		ID: "low-severity-dependency",
		Run: func(_ context.Context, _ harnessx.Target, _ harnessx.ResultStore) (harnessx.Result, error) {
			return harnessx.Result{}, nil
		},
		Findings: []harnessx.Finding{{ID: "low-severity-dependency", CVSSScore: 2.0}},
	})
	s.AddCheck(harnessx.Check{
		ID:        "high-severity-dependent",
		DependsOn: []harnessx.CheckID{"low-severity-dependency"},
		Run: func(_ context.Context, _ harnessx.Target, _ harnessx.ResultStore) (harnessx.Result, error) {
			return harnessx.Result{Data: &finding.Finding{Parameter: "high-finding"}}, nil
		},
		Findings: []harnessx.Finding{{ID: "high-severity-dependent", CVSSScore: 7.0}},
	})

	report, errs, err := s.Execute(context.TODO(), nil)

	require.NoError(t, err)
	assert.Empty(t, errs)
	var active []reportx.Finding
	for _, f := range report.Findings {
		if f.Status == reportx.StatusActive {
			active = append(active, f)
		}
	}
	require.Len(t, active, 1)
	assert.Equal(t, "high-finding", active[0].Parameter)
}

// TestScanExecuteWithIncludeScansMatchingNothingFails guards the other side:
// --scans matching no registered check must not silently fall back to "run
// everything"; it is reported as an error since it is most likely a typo.
func TestScanExecuteWithIncludeScansMatchingNothingFails(t *testing.T) {
	op := operation.MustNewOperation(http.MethodGet, "http://localhost:8080/", nil, nil)
	operations := operation.Operations{op}
	s, _ := scan.NewScan(harnessx.New(), operations, &scan.ScanOptions{
		IncludeScans: []string{"no-such-check"},
	})
	s.AddCheck(harnessx.Check{
		ID:    "test-handler",
		Scope: harnessx.ScopePerResource,
		RunResource: func(_ context.Context, _ harnessx.Target, _ harnessx.Resource, _ harnessx.ResultStore) (harnessx.Result, error) {
			return harnessx.Result{Data: &finding.Finding{Parameter: "test-finding"}}, nil
		},
	})

	report, _, err := s.Execute(context.TODO(), nil)

	assert.EqualError(t, err, "no scan matches no-such-check")
	assert.Nil(t, report)
}

func TestNewScanWithInvalidScanPattern(t *testing.T) {
	op := operation.MustNewOperation(http.MethodGet, "http://localhost:8080/", nil, nil)

	_, err := scan.NewScan(harnessx.New(), operation.Operations{op}, &scan.ScanOptions{
		ExcludeScans: []string{"jwt.["},
	})

	assert.ErrorContains(t, err, `invalid scan pattern "jwt.["`)
}

func TestScanExecuteScanPatternsAreAnchored(t *testing.T) {
	tests := []struct {
		name     string
		exclude  []string
		expected []string
	}{
		{name: "partial word matches nothing", exclude: []string{"http"}, expected: []string{"jwt.alg_none", "misconfiguration.http_headers_csp_missing", "misconfiguration.http_trace"}},
		{name: "family prefix", exclude: []string{"misconfiguration.http_headers"}, expected: []string{"jwt.alg_none", "misconfiguration.http_trace"}},
		{name: "category prefix", exclude: []string{"jwt"}, expected: []string{"misconfiguration.http_headers_csp_missing", "misconfiguration.http_trace"}},
		{name: "glob", exclude: []string{"misconfiguration.*"}, expected: []string{"jwt.alg_none"}},
		{name: "exact id", exclude: []string{"misconfiguration.http_trace"}, expected: []string{"jwt.alg_none", "misconfiguration.http_headers_csp_missing"}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			op := operation.MustNewOperation(http.MethodGet, "http://localhost:8080/", nil, nil)
			s, err := scan.NewScan(harnessx.New(), operation.Operations{op}, &scan.ScanOptions{ExcludeScans: tt.exclude})
			require.NoError(t, err)
			for _, id := range []string{"jwt.alg_none", "misconfiguration.http_headers_csp_missing", "misconfiguration.http_trace"} {
				s.AddCheck(harnessx.Check{
					ID:    harnessx.CheckID(id),
					Scope: harnessx.ScopePerResource,
					RunResource: func(_ context.Context, _ harnessx.Target, _ harnessx.Resource, _ harnessx.ResultStore) (harnessx.Result, error) {
						return harnessx.Result{Data: &finding.Finding{Parameter: id}}, nil
					},
				})
			}

			report, _, err := s.Execute(context.TODO(), nil)

			require.NoError(t, err)
			var got []string
			for _, f := range report.Findings {
				got = append(got, f.Parameter)
			}
			assert.ElementsMatch(t, tt.expected, got)
		})
	}
}

func TestScanExecuteReportsCheckErrorsAndCoverage(t *testing.T) {
	op := operation.MustNewOperation(http.MethodGet, "http://localhost:8080/", nil, nil)
	operations := operation.Operations{op}
	s, _ := scan.NewScan(harnessx.New(), operations, nil)
	s.AddCheck(harnessx.Check{
		ID:    "failing-handler",
		Scope: harnessx.ScopePerResource,
		RunResource: func(_ context.Context, _ harnessx.Target, _ harnessx.Resource, _ harnessx.ResultStore) (harnessx.Result, error) {
			return harnessx.Result{}, errors.New("request timed out")
		},
	})
	s.AddCheck(harnessx.Check{
		ID:    "test-handler",
		Scope: harnessx.ScopePerResource,
		RunResource: func(_ context.Context, _ harnessx.Target, _ harnessx.Resource, _ harnessx.ResultStore) (harnessx.Result, error) {
			return harnessx.Result{}, nil
		},
	})

	report, errs, err := s.Execute(context.TODO(), nil)

	require.NoError(t, err)
	assert.Len(t, errs, 1)
	assert.Equal(t, []reportx.ScanError{{
		CheckID:  "failing-handler",
		Resource: "http://localhost:8080/",
		Message:  "request timed out",
	}}, report.Errors)
	assert.Equal(t, reportx.Coverage{Run: 1, Errored: 1}, report.Coverage)
}

func TestScanExecuteSetsCheckLinkAsReference(t *testing.T) {
	op := operation.MustNewOperation(http.MethodGet, "http://localhost:8080/", nil, nil)
	operations := operation.Operations{op}
	s, _ := scan.NewScan(harnessx.New(), operations, nil)
	s.AddCheck(harnessx.Check{
		ID:    "test-handler",
		Scope: harnessx.ScopePerResource,
		RunResource: func(_ context.Context, _ harnessx.Target, _ harnessx.Resource, _ harnessx.ResultStore) (harnessx.Result, error) {
			return harnessx.Result{Data: &finding.Finding{Parameter: "test-finding"}}, nil
		},
		Findings: []harnessx.Finding{{ID: "test-handler", Link: "https://www.cerberauth.com/docs/test-handler"}},
	})

	report, _, err := s.Execute(context.TODO(), nil)

	require.NoError(t, err)
	require.Equal(t, 1, len(report.Findings))
	assert.Equal(t, "http://localhost:8080/", report.Findings[0].URL)
	assert.Equal(t, []string{"https://www.cerberauth.com/docs/test-handler"}, report.Findings[0].References)
}

func TestScanExecuteRedactsAPIKeyHeaderFromEvidence(t *testing.T) {
	apiKey := "secret-api-key"
	securityScheme := auth.MustNewAPIKeySecurityScheme("X-Custom-Token", auth.InHeader, &apiKey)
	op := operation.MustNewOperation(http.MethodGet, "http://localhost:8080/", nil, nil)
	op.SetSecuritySchemes([]*auth.SecurityScheme{securityScheme})
	operations := operation.Operations{op}
	s, _ := scan.NewScan(harnessx.New(), operations, nil)
	s.AddCheck(harnessx.Check{
		ID:    "test-handler",
		Scope: harnessx.ScopePerResource,
		RunResource: func(_ context.Context, _ harnessx.Target, _ harnessx.Resource, _ harnessx.ResultStore) (harnessx.Result, error) {
			req, _ := http.NewRequest(http.MethodGet, "http://localhost:8080/", nil)
			req.Header.Set("X-Custom-Token", apiKey)
			return harnessx.Result{Data: &finding.Finding{
				Operation: op,
				Attempt:   &finding.Attempt{ID: "attempt", Request: req},
			}}, nil
		},
	})

	report, _, err := s.Execute(context.TODO(), nil)

	require.NoError(t, err)
	require.Equal(t, 1, len(report.Findings))
	ev, ok := report.Findings[0].Evidence.(*evidence.HTTPEvidence)
	require.True(t, ok)
	assert.Equal(t, []string{enrich.RedactedValue}, ev.RequestHeaders["X-Custom-Token"])
}

func TestGetTargetOptions(t *testing.T) {
	t.Run("returns the options of a target built by Execute", func(t *testing.T) {
		target := harnessx.Target{Data: &scan.TargetOptions{AllowUnsafeMethods: true}}

		assert.True(t, scan.GetTargetOptions(target).AllowUnsafeMethods)
	})

	t.Run("defaults to the safest options", func(t *testing.T) {
		assert.False(t, scan.GetTargetOptions(harnessx.Target{}).AllowUnsafeMethods)
		assert.False(t, scan.GetTargetOptions(harnessx.Target{Data: (*scan.TargetOptions)(nil)}).AllowUnsafeMethods)
		assert.False(t, scan.GetTargetOptions(harnessx.Target{Data: "unexpected"}).AllowUnsafeMethods)
	})
}

func TestScanExecute_SkipUnknownScans(t *testing.T) {
	op := operation.MustNewOperation(http.MethodGet, "http://localhost:8080/", nil, nil)
	s, _ := scan.NewScan(harnessx.New(), operation.Operations{op}, &scan.ScanOptions{
		IncludeScans:     []string{"category", "enterprise.check"},
		SkipUnknownScans: true,
	})
	s.AddCheck(harnessx.Check{
		ID:    "category.test-handler",
		Scope: harnessx.ScopePerResource,
		RunResource: func(_ context.Context, _ harnessx.Target, _ harnessx.Resource, _ harnessx.ResultStore) (harnessx.Result, error) {
			return harnessx.Result{Data: &finding.Finding{Parameter: "test-finding"}}, nil
		},
	})

	report, _, err := s.Execute(context.TODO(), nil)

	require.NoError(t, err)
	assert.Equal(t, []string{"enterprise.check"}, s.UnknownScans)
	assert.Equal(t, 1, len(report.Findings))
}

func TestNewScan_OperationFilter(t *testing.T) {
	users := operation.MustNewOperation(http.MethodGet, "http://localhost:8080/users", nil, nil)
	internal := operation.MustNewOperation(http.MethodGet, "http://localhost:8080/internal/metrics", nil, nil)

	s, err := scan.NewScan(harnessx.New(), operation.Operations{users, internal}, &scan.ScanOptions{
		Operations: &scan.OperationFilter{ExcludePaths: []string{"/internal/**"}},
	})
	require.NoError(t, err)
	assert.Equal(t, operation.Operations{users}, s.Operations)

	_, err = scan.NewScan(harnessx.New(), operation.Operations{internal}, &scan.ScanOptions{
		Operations: &scan.OperationFilter{ExcludePaths: []string{"/internal/**"}},
	})
	assert.EqualError(t, err, "no operation matches the operation filters")
}

func TestMatchesScanID(t *testing.T) {
	assert.True(t, scan.MatchesScanID("misconfiguration.http_headers", "misconfiguration.http_headers_hsts_missing"))
	assert.True(t, scan.MatchesScanID("misconfiguration.*", "misconfiguration.http_trace"))
	assert.False(t, scan.MatchesScanID("http", "misconfiguration.http_trace"))
}
