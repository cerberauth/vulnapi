package cmd

import (
	"bytes"
	"context"
	"net/http"
	"testing"

	"github.com/cerberauth/harnessx"
	"github.com/cerberauth/vulnapi/internal/operation"
	"github.com/cerberauth/vulnapi/scan"
	"github.com/spf13/cobra"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestWritePlans(t *testing.T) {
	op := operation.MustNewOperation(http.MethodGet, "http://127.0.0.1:1/", nil, nil)
	newScan := func() *scan.Scan {
		s, err := scan.NewScan(harnessx.New(), operation.Operations{op}, nil)
		require.NoError(t, err)
		s.AddCheck(harnessx.Check{ID: "skipped.check", Name: "Skipped", Run: func(context.Context, harnessx.Target, harnessx.ResultStore) (harnessx.Result, error) {
			return harnessx.Result{}, nil
		}, Skip: harnessx.SkipWhen(func(context.Context, harnessx.Target, harnessx.ResultStore) string { return "not applicable" })})
		return s
	}
	c := &cobra.Command{}
	c.Flags().String("format", "terminal", "")
	c.Flags().String("callback-url", "", "")
	require.NoError(t, c.ParseFlags([]string{"--callback-url", "http://callback.example.com"}))
	var out bytes.Buffer
	c.SetOut(&out)

	require.NoError(t, writePlans(context.Background(), c, []*scan.Scan{newScan()}))
	assert.Contains(t, out.String(), "Target: http://127.0.0.1:1/")
	assert.Contains(t, out.String(), "skipped.check  not applicable")

	out.Reset()
	require.NoError(t, c.Flags().Set("format", "json"))
	require.NoError(t, writePlans(context.Background(), c, []*scan.Scan{newScan(), newScan()}))
	assert.Equal(t, byte('['), out.Bytes()[0])

	_, err := dryRunTransport{}.RoundTrip(nil)
	assert.ErrorIs(t, err, errDryRun)
	assert.ErrorIs(t, plannedCallback{}.Handle("", nil), errDryRun)
}

func TestOperationFlagsOverrideTheFile(t *testing.T) {
	c := &cobra.Command{}
	RegisterOperationFlags(c)
	require.NoError(t, c.ParseFlags([]string{"--tag", "users", "--method", "get"}))
	options := &Options{Operations: &scan.OperationFilter{Tags: []string{"books"}, Paths: []string{"/v1/**"}}}

	options.applyOperationFlags(c)

	assert.Equal(t, &scan.OperationFilter{Tags: []string{"users"}, Methods: []string{"get"}, Paths: []string{"/v1/**"}}, options.Operations)
	assert.Equal(t, &scan.OperationFilter{Tags: []string{"users"}, Methods: []string{"get"}}, options.FlagOperations)
}
