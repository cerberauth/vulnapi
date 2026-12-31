package scan_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/cerberauth/harnessx"
	"github.com/cerberauth/reportx"
	"github.com/cerberauth/vulnapi/operation"
	"github.com/cerberauth/vulnapi/scan"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// library is a pack knowing nothing about operations: its checks read a method
// from the target data.
func library() []harnessx.Check {
	return []harnessx.Check{
		{ID: "lib.fetch", Scope: harnessx.ScopeGlobal, Findings: []harnessx.Finding{{ID: "fetched"}}, Run: func(_ context.Context, target harnessx.Target, _ harnessx.ResultStore) (harnessx.Result, error) {
			return harnessx.DataResult(target.Data), nil
		}},
		{ID: "lib.check", Name: "Library Check", Scope: harnessx.ScopeGlobal, DependsOn: []harnessx.CheckID{"lib.fetch"}, Findings: []harnessx.Finding{{ID: "lib-finding", Link: "https://library.test"}}, Run: func(_ context.Context, target harnessx.Target, store harnessx.ResultStore) (harnessx.Result, error) {
			fetched, ok := harnessx.GetData[string](store, "lib.fetch")
			if !ok || fetched != target.Data {
				return harnessx.Result{}, errors.New("missing the result of the dependency")
			}
			return harnessx.Result{Observations: []harnessx.Observation{{FindingID: "lib-finding", Title: "seen", Evidence: fetched}}}, nil
		}},
		{ID: "lib.unused", Scope: harnessx.ScopeGlobal, Findings: []harnessx.Finding{{ID: "unused"}}, Run: func(context.Context, harnessx.Target, harnessx.ResultStore) (harnessx.Result, error) {
			return harnessx.Result{}, nil
		}},
	}
}

func TestPackRunsLibraryChecksOnEachOperation(t *testing.T) {
	pack := scan.Pack{
		Checks:  library(),
		Expose:  []scan.PackCheck{{Source: "lib.check", ID: "category.check", Link: "https://docs.test", Aliases: []string{"category.old"}}},
		Targets: scan.KindREST,
		Context: func(_ context.Context, _ harnessx.Target, op *operation.Operation) (any, error) {
			return op.Method + " " + op.URL.Path, nil
		},
	}
	registry := scan.NewRegistry(pack.MustRegistrations()...)

	registrations := registry.All()
	require.Equal(t, []harnessx.CheckID{"lib.context", "lib.fetch", "category.check"}, checkIDs(registrations))
	assert.True(t, registrations[0].Preparation)
	assert.True(t, registrations[1].Check.Internal)
	assert.Equal(t, "https://docs.test", registrations[2].Check.Findings[0].Link)
	assert.Equal(t, "https://library.test", library()[1].Findings[0].Link)
	assert.True(t, registry.Matches("category.old", "category.check"))

	server := httptest.NewServer(http.NotFoundHandler())
	defer server.Close()
	s, err := scan.NewScan(harnessx.New(), operation.Operations{
		operation.MustNewOperation(http.MethodGet, server.URL+"/a", nil, nil),
		operation.MustNewOperation(http.MethodPost, server.URL+"/b", nil, nil),
	}, &scan.ScanOptions{IncludeScans: []string{"category.old"}})
	require.NoError(t, err)
	for _, registration := range registry.Select(scan.KindREST) {
		s.Add(registration)
	}
	report, errs, err := s.Execute(t.Context(), nil)

	require.NoError(t, err)
	require.Empty(t, errs)
	var evidence []string
	for _, f := range report.Findings {
		if f.Status == reportx.StatusActive {
			assert.Equal(t, "category.check", f.ID)
			evidence = append(evidence, f.Parameter)
		}
	}
	assert.ElementsMatch(t, []string{"GET /a", "POST /b"}, evidence)
	assert.Equal(t, 2, report.Coverage.Run)
}

func TestPackWithoutContext(t *testing.T) {
	registrations, err := scan.Pack{Checks: library(), Expose: []scan.PackCheck{{Source: "lib.unused"}}, Targets: scan.KindREST}.Registrations()

	require.NoError(t, err)
	require.Equal(t, []harnessx.CheckID{"lib.unused"}, checkIDs(registrations))
	assert.False(t, registrations[0].Preparation)
}

func TestPackContextNeedsAnOperation(t *testing.T) {
	registrations := scan.Pack{
		Checks: library(), Expose: []scan.PackCheck{{Source: "lib.unused"}}, Targets: scan.KindREST,
		Context: func(context.Context, harnessx.Target, *operation.Operation) (any, error) { return "", nil },
	}.MustRegistrations()

	_, err := registrations[0].Check.RunResource(t.Context(), harnessx.Target{}, harnessx.Resource{ID: "no-op"}, nil)

	assert.Error(t, err)
}

func TestPackRejectsInvalidDeclarations(t *testing.T) {
	for name, expose := range map[string][]scan.PackCheck{
		"nothing exposed":   nil,
		"unknown check":     {{Source: "lib.missing"}},
		"same source twice": {{Source: "lib.check"}, {Source: "lib.check", ID: "other.id"}},
		"same ID twice":     {{Source: "lib.check"}, {Source: "lib.unused", ID: "lib.check"}},
	} {
		t.Run(name, func(t *testing.T) {
			pack := scan.Pack{Checks: library(), Expose: expose, Targets: scan.KindREST}
			_, err := pack.Registrations()
			require.Error(t, err)
			assert.Panics(t, func() { pack.MustRegistrations() })
		})
	}
}

func TestPackConfidence(t *testing.T) {
	library := []harnessx.Check{{
		ID:         "lib.check",
		Scope:      harnessx.ScopeGlobal,
		Confidence: harnessx.ConfidenceTentative,
		Run: func(context.Context, harnessx.Target, harnessx.ResultStore) (harnessx.Result, error) {
			return harnessx.Result{}, nil
		},
	}}
	for override, want := range map[harnessx.Confidence]harnessx.Confidence{
		"":                          harnessx.ConfidenceTentative,
		harnessx.ConfidenceConfirmed: harnessx.ConfidenceConfirmed,
	} {
		registrations, err := scan.Pack{Checks: library, Expose: []scan.PackCheck{{Source: "lib.check", Confidence: override}}, Targets: scan.KindAPI}.Registrations()
		require.NoError(t, err)
		assert.Equal(t, want, registrations[0].Check.Confidence)
	}
}
