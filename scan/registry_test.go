package scan_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/cerberauth/harnessx"
	"github.com/cerberauth/reportx"
	"github.com/cerberauth/vulnapi/auth"
	"github.com/cerberauth/vulnapi/finding"
	"github.com/cerberauth/vulnapi/operation"
	"github.com/cerberauth/vulnapi/request"
	"github.com/cerberauth/vulnapi/scan"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const token = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxIn0.8K1m2VvQxkFqkq2b1gqjzJk0b0v0y1x7m2nq3o4p5r6"

func fetches(ctx context.Context, _ harnessx.Target, resource harnessx.Resource, _ harnessx.ResultStore) (harnessx.Result, error) {
	op, _ := harnessx.ResourceDataAs[*operation.Operation](resource)
	attempt, err := finding.Fetch(ctx, op, op.PrimarySecurityScheme())
	if err != nil {
		return harnessx.Result{}, err
	}
	return harnessx.DataResult(&finding.Finding{Attempt: attempt}), nil
}

func check(id harnessx.CheckID, dependsOn ...harnessx.CheckID) harnessx.Check {
	return harnessx.Check{
		ID: id, Name: string(id), DependsOn: dependsOn, Scope: harnessx.ScopePerResource,
		Findings: []harnessx.Finding{{ID: harnessx.FindingID(id), CVSSScore: 5}}, RunResource: fetches,
	}
}

func internal(id harnessx.CheckID) harnessx.Check {
	c := check(id)
	c.Internal, c.Findings = true, nil
	return c
}

func checkIDs(registrations []scan.Registration) []harnessx.CheckID {
	var out []harnessx.CheckID
	for _, registration := range registrations {
		out = append(out, registration.Check.ID)
	}
	return out
}

func TestRegistrySelectKeepsDependencies(t *testing.T) {
	registry := scan.NewRegistry(
		scan.Registration{Check: internal("a.fetch"), Targets: scan.KindREST},
		scan.Registration{Check: check("a.rest"), Targets: scan.KindREST},
		scan.Registration{Check: check("a.discovery", "a.fetch", "not.registered"), Targets: scan.KindDiscovery},
	)

	assert.Equal(t, []harnessx.CheckID{"a.fetch", "a.rest"}, checkIDs(registry.Select(scan.KindREST)))
	assert.Equal(t, []harnessx.CheckID{"a.fetch", "a.discovery"}, checkIDs(registry.Select(scan.KindDiscovery)))
	assert.Empty(t, registry.Select(scan.KindGraphQL))
	assert.Len(t, registry.All(), 3)
}

func TestRegistryRejectsInvalidRegistrations(t *testing.T) {
	global := check("a.global")
	global.Scope, global.RunResource = harnessx.ScopeGlobal, nil
	global.Run = func(context.Context, harnessx.Target, harnessx.ResultStore) (harnessx.Result, error) {
		return harnessx.Result{}, nil
	}
	noRun := check("a.no_run")
	noRun.RunResource = nil
	noFinding := check("a.no_finding")
	noFinding.Findings = nil

	for name, registration := range map[string]scan.Registration{
		"no ID":                    {Check: check(""), Targets: scan.KindREST},
		"no target":                {Check: check("a.check")},
		"no run function":          {Check: noRun, Targets: scan.KindREST},
		"no finding":               {Check: noFinding, Targets: scan.KindREST},
		"unknown auth":             {Check: check("a.check"), Targets: scan.KindREST, Auth: "password"},
		"auth of a global check":   {Check: global, Targets: scan.KindREST, Auth: scan.AuthAny},
		"preparation not internal": {Check: check("a.check"), Targets: scan.KindREST, Preparation: true},
	} {
		t.Run(name, func(t *testing.T) {
			registry := scan.NewRegistry()
			require.Error(t, registry.Register(registration))
			assert.Empty(t, registry.All())
			assert.Panics(t, func() { scan.NewRegistry(registration) })
		})
	}

	registry := scan.NewRegistry()
	valid := scan.Registration{Check: check("a.check"), Targets: scan.KindREST}
	require.Error(t, registry.Register(valid, valid))
	assert.Empty(t, registry.All(), "none is added when one is invalid")
	require.NoError(t, registry.Register(valid))
	assert.Error(t, registry.Register(valid))
}

func TestRegistryMatchesFormerIDs(t *testing.T) {
	registry := scan.NewRegistry(scan.Registration{Check: check("new.id"), Targets: scan.KindREST, Aliases: []string{"old.id"}})

	assert.True(t, registry.Matches("new.id", "new.id"))
	assert.True(t, registry.Matches("old", "new.id"))
	assert.False(t, registry.Matches("other", "new.id"))
	assert.Equal(t, []string{"old.id"}, registry.Aliases("new.id"))
	assert.Empty(t, registry.Aliases("unknown"))

	var none *scan.Registry
	assert.True(t, none.Matches("new.*", "new.id"))
	assert.False(t, none.Matches("old.id", "new.id"))
	assert.Empty(t, none.All())
	assert.Empty(t, none.Select(scan.KindAPI))
}

func skipReason(t *testing.T, registration scan.Registration, schemes ...*auth.SecurityScheme) string {
	t.Helper()
	server := httptest.NewServer(http.NotFoundHandler())
	defer server.Close()
	op := operation.MustNewOperation(http.MethodGet, server.URL, nil, nil)
	op.SetSecuritySchemes(schemes)
	s, err := scan.NewScan(harnessx.New(), operation.Operations{op}, nil)
	require.NoError(t, err)
	_, _, err = s.Add(registration).Execute(t.Context(), nil)
	require.NoError(t, err)
	if len(s.NotRun) == 0 {
		return ""
	}
	return s.NotRun[0].Reason
}

func TestRegistrationAuthSkipsOperations(t *testing.T) {
	jwt, opaque := token, "opaque"
	jwtScheme := auth.MustNewAuthorizationBearerSecurityScheme("bearer", &jwt)
	require.NoError(t, jwtScheme.SetTokenFormat(auth.JWTTokenFormat))
	opaqueScheme := auth.MustNewAuthorizationBearerSecurityScheme("bearer", &opaque)
	none := auth.MustNewNoAuthSecurityScheme()

	anyAuth := scan.Registration{Check: check("a.any"), Targets: scan.KindREST, Auth: scan.AuthAny}
	assert.Equal(t, "operation has no authentication", skipReason(t, anyAuth, none))
	assert.Empty(t, skipReason(t, anyAuth, opaqueScheme))

	needsJWT := scan.Registration{Check: check("a.jwt"), Targets: scan.KindREST, Auth: scan.AuthJWT}
	assert.Equal(t, "security scheme is not a JWT bearer token", skipReason(t, needsJWT, opaqueScheme))
	assert.Equal(t, "operation allows anonymous access", skipReason(t, needsJWT, jwtScheme, none))
	assert.Empty(t, skipReason(t, needsJWT, jwtScheme))

	own := check("a.own")
	own.Skip = harnessx.SkipResourceWhen(func(context.Context, harnessx.Target, harnessx.Resource, harnessx.ResultStore) string {
		return "own reason"
	})
	assert.Equal(t, "own reason", skipReason(t, scan.Registration{Check: own, Targets: scan.KindREST, Auth: scan.AuthAny}, none))
}

// two scans of one process keep their own client, filters and title, even when
// they are given the same options
func TestConcurrentScansShareNothing(t *testing.T) {
	registry := scan.NewRegistry(
		scan.Registration{Check: check("a.one"), Targets: scan.KindREST, Aliases: []string{"old.one"}},
		scan.Registration{Check: check("a.two"), Targets: scan.KindREST},
	)
	options := &scan.ScanOptions{Registry: registry, ExcludeScans: []string{"old.one"}}

	const scans = 4
	var requests [scans]atomic.Int64
	var wg sync.WaitGroup
	for i := range scans {
		wg.Add(1)
		go func() {
			defer wg.Done()
			server := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { requests[i].Add(1) }))
			defer server.Close()
			client := request.NewClient(request.NewClientOptions{})
			var operations operation.Operations
			for _, path := range []string{"/a", "/b", "/c"} {
				operations = append(operations, operation.MustNewOperation(http.MethodGet, server.URL+path, nil, client))
			}
			s, err := scan.NewScan(harnessx.New(), operations, options)
			if !assert.NoError(t, err) {
				return
			}
			for _, registration := range registry.Select(scan.KindREST) {
				s.Add(registration)
			}

			progress := 0
			report, errs, err := s.Execute(t.Context(), func(*scan.OperationScan) { progress++ })

			assert.NoError(t, err)
			assert.Empty(t, errs)
			assert.Equal(t, 3, progress)
			active := 0
			for _, f := range report.Findings {
				if f.Status == reportx.StatusActive {
					assert.Equal(t, "a.two", f.ID)
					active++
				}
			}
			assert.Equal(t, 3, active)
		}()
	}
	wg.Wait()

	for i := range requests {
		assert.EqualValues(t, 3, requests[i].Load())
	}
	assert.Equal(t, scan.ScanOptions{Registry: registry, ExcludeScans: []string{"old.one"}}, *options, "the options given are not modified")
}
