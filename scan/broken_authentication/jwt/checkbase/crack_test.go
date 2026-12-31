package checkbase

import (
	"context"
	"testing"

	"github.com/cerberauth/harnessx"
	jwtopcheckbase "github.com/cerberauth/jwtop/jwt/crack/checkbase"
	"github.com/cerberauth/vulnapi/scan"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestOperationsSharingATokenAreCrackedOnce(t *testing.T) {
	runs := 0
	check := crackOncePerToken(harnessx.Check{RunResource: func(_ context.Context, _ harnessx.Target, resource harnessx.Resource, store harnessx.ResultStore) (harnessx.Result, error) {
		runs++
		result, _ := store.GetForResource(ProbeCtxCheckID, resource.ID)
		pctx, _ := harnessx.DataAs[*jwtopcheckbase.ProbeCtx](result)
		pctx.CrackedHMACSecret = "secret"
		return harnessx.Result{Data: "found"}, nil
	}})
	target := harnessx.Target{Data: &scan.TargetOptions{CrackCache: scan.NewCrackCache()}}

	for _, id := range []string{"a", "b", "c"} {
		pctx := &jwtopcheckbase.ProbeCtx{TokenString: "token"}
		store := harnessx.NewStaticResultStore(harnessx.Result{CheckID: ProbeCtxCheckID, ResourceID: id, Data: pctx})

		result, err := check.RunResource(context.Background(), target, harnessx.Resource{ID: id}, store)

		require.NoError(t, err)
		assert.Equal(t, "found", result.Data)
		assert.Equal(t, "secret", pctx.CrackedHMACSecret)
	}
	assert.Equal(t, 1, runs)
}
