package replay

import (
	"context"
	"net/http"
	"testing"

	"github.com/cerberauth/x/telemetryx/skipreason"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cerberauth/vulnapi/operation"
	"github.com/cerberauth/vulnapi/scan"
)

func TestSkipsWithoutSecondIdentity(t *testing.T) {
	op := operation.MustNewOperation(http.MethodGet, "http://127.0.0.1:1", nil, nil)

	result, err := run(context.Background(), scan.TargetOptions{}, op, Objects)
	require.NoError(t, err)

	assert.Equal(t, skipreason.MissingCredential, skipreason.Code(result.SkipReason))
}
