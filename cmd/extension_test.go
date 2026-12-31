package cmd_test

import (
	"bytes"
	"context"
	"testing"

	"github.com/cerberauth/harnessx"
	"github.com/cerberauth/vulnapi/cmd"
	"github.com/cerberauth/vulnapi/scan"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

var extension = scan.Registration{Targets: scan.KindREST, Check: harnessx.Check{
	ID: "extension.check", Name: "Extension", Scope: harnessx.ScopePerResource, Findings: []harnessx.Finding{{ID: "extension", CVSSScore: 5}},
	RunResource: func(context.Context, harnessx.Target, harnessx.Resource, harnessx.ResultStore) (harnessx.Result, error) {
		return harnessx.Result{}, nil
	},
}}

func TestExtensionsAddChecksToTheCommands(t *testing.T) {
	for name, args := range map[string][]string{
		"checks":  {"checks", "--format", "json"},
		"dry run": {"scan", "curl", "http://localhost:8080/", "--dry-run", "--scans", "extension"},
	} {
		t.Run(name, func(t *testing.T) {
			var out bytes.Buffer
			root := cmd.NewRootCmd("test", "test", "test", extension)
			root.SetOut(&out)
			root.SetArgs(append(args, "--sqa-opt-out"))
			require.NoError(t, root.ExecuteContext(t.Context()))
			assert.Contains(t, out.String(), "extension.check")
		})
	}
}
