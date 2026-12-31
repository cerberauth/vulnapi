package checklist_test

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/cerberauth/vulnapi/internal/checklist"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func write(t *testing.T, root, file, content string) {
	t.Helper()
	require.NoError(t, os.MkdirAll(filepath.Join(root, filepath.Dir(file)), 0o750))
	require.NoError(t, os.WriteFile(filepath.Join(root, file), []byte(content), 0o600))
}

func TestGenerateListsThePackagesRegisteringChecks(t *testing.T) {
	root := t.TempDir()
	write(t, root, "category/my_check/my_check.go", "package mycheck\n\nvar Registrations = []scan.Registration{}\n")
	write(t, root, "category/helper/helper.go", "package helper\n\nfunc Help() {}\n")
	write(t, root, "category/test/only_test.go", "package test\n\nvar Registrations = []scan.Registration{}\n")
	write(t, root, "registry.go", "package scan\n\ntype Registration struct{}\n\nvar other, registrations int\n")

	source, err := checklist.Generate(root)

	require.NoError(t, err)
	assert.Contains(t, string(source), `categorymycheck "github.com/cerberauth/vulnapi/scan/category/my_check"`)
	assert.Contains(t, string(source), "categorymycheck.Registrations,")
	assert.NotContains(t, string(source), "helper")
	assert.NotContains(t, string(source), "test")
}

func TestGenerateFailsWithoutCheck(t *testing.T) {
	_, err := checklist.Generate(t.TempDir())
	assert.Error(t, err)

	_, err = checklist.Generate(filepath.Join(t.TempDir(), "missing"))
	assert.Error(t, err)
}

func TestGenerateFailsOnInvalidSource(t *testing.T) {
	root := t.TempDir()
	write(t, root, "broken/broken.go", "not go")

	_, err := checklist.Generate(root)

	assert.Error(t, err)
}
