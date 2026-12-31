package server

import (
	"context"
	"errors"
	"net"
	"net/http"
	"time"
)

const shutdownTimeout = 10 * time.Second

// Serve accepts requests on listener and runs the jobs until ctx is done. It
// refuses to listen beyond the loopback interface without authentication.
func (s *Server) Serve(ctx context.Context, listener net.Listener) error {
	if _, open := s.auth.(loopbackAuthenticator); open && !IsLoopback(listener.Addr().String()) {
		_ = listener.Close()
		return errors.New("authentication is required to listen beyond the loopback interface")
	}

	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	httpServer := &http.Server{
		Handler:           s.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       time.Minute,
		WriteTimeout:      time.Minute,
		IdleTimeout:       2 * time.Minute,
	}
	workers := make(chan struct{})
	go func() {
		defer close(workers)
		s.Run(ctx)
	}()
	served := make(chan error, 1)
	go func() { served <- httpServer.Serve(listener) }()

	var err error
	select {
	case err = <-served:
	case <-ctx.Done():
		shutdownCtx, stop := context.WithTimeout(context.WithoutCancel(ctx), shutdownTimeout)
		defer stop()
		err = httpServer.Shutdown(shutdownCtx)
	}
	cancel()
	<-workers
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}
