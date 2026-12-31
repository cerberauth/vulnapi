package main

import (
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

var terminalWrite = regexp.MustCompile(`\bfmt\.Print|\bos\.Std(out|err)\b`)

// library packages report through their logger, only the commands write to the
// terminal
func TestLibraryPackagesDoNotWriteToTheTerminal(t *testing.T) {
	for _, root := range []string{"openapi", "scan", "scenario", "internal"} {
		err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() && filepath.ToSlash(path) == "internal/cmd" {
				return fs.SkipDir
			}
			if d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
				return nil
			}
			content, err := os.ReadFile(path) //nolint:gosec // source files of the repository
			require.NoError(t, err)
			assert.NotRegexp(t, terminalWrite, string(content), path)
			return nil
		})
		require.NoError(t, err)
	}
}
