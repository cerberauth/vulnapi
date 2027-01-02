package proxyheaders

import (
	"context"
	"testing"

	"github.com/cerberauth/harnessx"
	"github.com/cerberauth/x/telemetryx/skipreason"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type noFetch struct{ harnessx.ResultStore }

func (noFetch) GetForResource(harnessx.CheckID, string) (harnessx.Result, bool) {
	return harnessx.Result{}, false
}

func TestFetchSkipsWithoutResponse(t *testing.T) {
	result, err := fetchCheck.RunResource(context.Background(), harnessx.Target{}, harnessx.Resource{}, noFetch{})
	require.NoError(t, err)

	assert.Equal(t, skipreason.DependencyFailed, skipreason.Code(result.SkipReason))
}
