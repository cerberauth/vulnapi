package checks_test

import (
	"context"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/cerberauth/harnessx"
	"github.com/cerberauth/vulnapi/internal/checklist"
	"github.com/cerberauth/vulnapi/scan"
	"github.com/cerberauth/vulnapi/scan/checks"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestBuiltinListIsUpToDate(t *testing.T) {
	want, err := checklist.Generate("..")
	require.NoError(t, err)
	got, err := os.ReadFile("builtin.go")
	require.NoError(t, err)
	assert.Equal(t, string(want), string(got), "run go generate ./scan/checks")
}

func TestEveryCheckDefinitionIsRegistered(t *testing.T) {
	builtin, err := os.ReadFile("builtin.go")
	require.NoError(t, err)
	err = filepath.WalkDir("..", func(path string, _ fs.DirEntry, err error) error {
		if err != nil || filepath.Base(path) != "check.yaml" {
			return err
		}
		dir := strings.TrimPrefix(filepath.ToSlash(filepath.Dir(path)), "../")
		assert.Contains(t, string(builtin), "/scan/"+dir+`"`, "%s has no Registrations variable", dir)
		return nil
	})
	require.NoError(t, err)
}

func ids(registrations []scan.Registration) map[harnessx.CheckID]bool {
	set := map[harnessx.CheckID]bool{}
	for _, registration := range registrations {
		set[registration.Check.ID] = true
	}
	return set
}

func TestDependenciesAreRegistered(t *testing.T) {
	registry := checks.NewRegistry()
	for _, kind := range []scan.TargetKind{scan.KindREST, scan.KindGraphQL, scan.KindDiscovery, scan.KindDomain} {
		selected := registry.Select(kind)
		registered := ids(selected)
		for _, registration := range selected {
			for _, dependency := range registration.Check.DependsOn {
				if dependency != scan.OperationsLoaderCheckID {
					assert.True(t, registered[dependency], "%s needs %s", registration.Check.ID, dependency)
				}
			}
		}
	}
}

func TestSelectByKind(t *testing.T) {
	registry := checks.NewRegistry()

	rest, graphql := ids(registry.Select(scan.KindREST)), ids(registry.Select(scan.KindGraphQL))
	assert.False(t, rest["graphql.introspection_enabled"])
	assert.True(t, graphql["graphql.introspection_enabled"])
	assert.True(t, graphql["jwt.alg_none"])

	assert.Equal(t, map[harnessx.CheckID]bool{
		"discover.discoverable_openapi": true, "discover.graphql": true, "discover.server_signature": true,
	}, ids(registry.Select(scan.KindDomain)))
	discovery := ids(registry.Select(scan.KindDiscovery))
	assert.Len(t, discovery, 7)
	assert.False(t, discovery["discover.accept_unauthenticated"])
}

func TestExtensionsAreAddedToBuiltinChecks(t *testing.T) {
	extension := scan.Registration{Targets: scan.KindREST, Check: harnessx.Check{
		ID: "extension.check", Scope: harnessx.ScopePerResource, Findings: []harnessx.Finding{{ID: "extension"}},
		RunResource: func(context.Context, harnessx.Target, harnessx.Resource, harnessx.ResultStore) (harnessx.Result, error) {
			return harnessx.Result{}, nil
		},
	}}

	assert.True(t, ids(checks.NewRegistry(extension).Select(scan.KindREST))["extension.check"])
	assert.False(t, ids(checks.NewRegistry().All())["extension.check"])
	assert.Panics(t, func() { checks.NewRegistry(checks.NewRegistry().All()[0]) }, "the ID is taken")
}
