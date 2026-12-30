package cmd

import (
	"context"
	"errors"
	"time"

	"github.com/cerberauth/harnessx/callback"
	"github.com/cerberauth/vulnapi/scan"
	"github.com/spf13/cobra"
)

const defaultCallbackWait = 5 * time.Second

// AddCallbackFlags registers the flags of the callback endpoint confirming
// out-of-band requests of the target.
func AddCallbackFlags(cmd *cobra.Command) {
	cmd.Flags().String("callback-listen", "", "Address to listen on for requests of the target, e.g. 0.0.0.0:8089 (enables the checks confirmed out of band)")
	cmd.Flags().String("callback-url", "", "Base URL the target reaches the callback endpoint at (defaults to the listener address)")
	cmd.Flags().String("callback-poll-url", "", "URL of your own collector, listing the requests received at --callback-url")
	cmd.Flags().Duration("callback-wait", defaultCallbackWait, "How long to wait for the target to request the callback URL")
}

// StartCallback sets up the callback endpoint the flags of cmd describe on
// options, and returns how to close it. Without any, options are unchanged.
func StartCallback(ctx context.Context, cmd *cobra.Command, options *scan.ScanOptions) (func(), error) {
	listen, _ := cmd.Flags().GetString("callback-listen")
	url, _ := cmd.Flags().GetString("callback-url")
	pollURL, _ := cmd.Flags().GetString("callback-poll-url")

	var collector callback.Collector
	switch {
	case listen != "" && pollURL != "":
		return nil, errors.New("--callback-listen and --callback-poll-url are exclusive")
	case listen != "":
		listener, err := callback.Listen(ctx, callback.ListenerOptions{Addr: listen, PublicURL: url})
		if err != nil {
			return nil, err
		}
		collector = listener
	case url != "" && pollURL != "":
		collector = callback.NewPoller(callback.PollerOptions{BaseURL: url, PollURL: pollURL})
	case url != "" || pollURL != "":
		return nil, errors.New("--callback-url needs --callback-listen or --callback-poll-url")
	default:
		return func() {}, nil
	}

	options.Callback = collector
	options.CallbackWait, _ = cmd.Flags().GetDuration("callback-wait")
	return func() { _ = collector.Close() }, nil
}
