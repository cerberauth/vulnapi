package serve_test

import (
	"context"
	"io"
	"testing"
	"time"

	"github.com/cerberauth/vulnapi/cmd/serve"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func execute(args ...string) error {
	command := serve.NewServeCmd()
	command.SetOut(io.Discard)
	command.SetErr(io.Discard)
	command.SetArgs(args)
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	return command.ExecuteContext(ctx)
}

func TestServeRunsUntilTheContextIsDone(t *testing.T) {
	t.Setenv(serve.TokenEnv, "token")
	t.Setenv("API_TOKEN", "api-token")

	require.NoError(t, execute("--listen", "127.0.0.1:0", "--allow-target", "example.com", "--credential", "staging=API_TOKEN"))
}

func TestServeRejectsItsFlags(t *testing.T) {
	t.Setenv(serve.TokenEnv, "")
	t.Setenv("EMPTY", "")

	for expected, args := range map[string][]string{
		"allowed target":             {},
		"--rate is required":         {"--allow-target", "a", "--rate", ""},
		"invalid rate":               {"--allow-target", "a", "--rate", "fast"},
		"expected name=VARIABLE":     {"--allow-target", "a", "--credential", "staging"},
		"variable EMPTY is empty":    {"--allow-target", "a", "--credential", "staging=EMPTY"},
		"an issuer and an audience":  {"--allow-target", "a", "--jwt-issuer", "http://127.0.0.1"},
		"authentication is required": {"--allow-target", "a", "--listen", "0.0.0.0:0"},
		"listen tcp":                 {"--allow-target", "a", "--listen", "nowhere"},
	} {
		assert.ErrorContains(t, execute(args...), expected, args)
	}
}
