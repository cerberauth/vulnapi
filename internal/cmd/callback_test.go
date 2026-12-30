package cmd_test

import (
	"context"
	"net/http"
	"testing"
	"time"

	"github.com/cerberauth/harnessx/callback"
	internalCmd "github.com/cerberauth/vulnapi/internal/cmd"
	"github.com/cerberauth/vulnapi/scan"
	"github.com/spf13/cobra"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func callbackCmd(t *testing.T, args ...string) *cobra.Command {
	t.Helper()
	cmd := &cobra.Command{}
	internalCmd.AddCallbackFlags(cmd)
	require.NoError(t, cmd.ParseFlags(args))
	return cmd
}

func TestStartCallback_Disabled(t *testing.T) {
	options := &scan.ScanOptions{}

	stop, err := internalCmd.StartCallback(t.Context(), callbackCmd(t), options)

	require.NoError(t, err)
	stop()
	assert.Nil(t, options.Callback)
}

func TestStartCallback_Listener(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	options := &scan.ScanOptions{}

	stop, err := internalCmd.StartCallback(ctx, callbackCmd(t, "--callback-listen", "127.0.0.1:0", "--callback-wait", "1s"), options)
	require.NoError(t, err)
	defer stop()

	listener, ok := options.Callback.(*callback.Listener)
	require.True(t, ok)
	assert.Equal(t, time.Second, options.CallbackWait)

	// the listener stops with the context of the scan
	cancel()
	select {
	case <-listener.Done():
	case <-time.After(5 * time.Second):
		t.Fatal("listener still running")
	}
	_, err = http.Get(listener.BaseURL()) //nolint:noctx,bodyclose // expected to fail
	assert.Error(t, err)
}

func TestStartCallback_ExternalCollector(t *testing.T) {
	options := &scan.ScanOptions{}

	stop, err := internalCmd.StartCallback(t.Context(), callbackCmd(t, "--callback-url", "http://collector", "--callback-poll-url", "http://collector/hits"), options)

	require.NoError(t, err)
	defer stop()
	assert.IsType(t, &callback.Poller{}, options.Callback)
}

func TestStartCallback_Invalid(t *testing.T) {
	for name, args := range map[string][]string{
		"url alone":        {"--callback-url", "http://collector"},
		"poll url alone":   {"--callback-poll-url", "http://collector/hits"},
		"listen and poll":  {"--callback-listen", "127.0.0.1:0", "--callback-poll-url", "http://collector/hits"},
		"unusable address": {"--callback-listen", "nowhere:-1"},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := internalCmd.StartCallback(t.Context(), callbackCmd(t, args...), &scan.ScanOptions{})

			assert.Error(t, err)
		})
	}
}
