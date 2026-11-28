package front

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"time"
)

// DefaultShutdownTimeout bounds how long front HTTP/UDS listeners wait for
// in-flight requests to finish during SIGTERM/SIGINT graceful shutdown.
const DefaultShutdownTimeout = 30 * time.Second

// serveGracefully runs srv on ln until ctx ends or Serve returns an unexpected error.
// When ctx is canceled, Shutdown closes ln immediately (refusing new connections),
// triggers onDrain (if set), waits up to timeout for active requests to finish,
// and falls back to srv.Close if the deadline expires so Serve always exits cleanly.
func serveGracefully(ctx context.Context, role string, srv *http.Server, ln net.Listener, timeout time.Duration, onDrain func()) error {
	if timeout < 0 {
		_ = ln.Close()
		return fmt.Errorf("front %s: negative shutdown timeout %s", role, timeout)
	}
	if timeout == 0 {
		timeout = DefaultShutdownTimeout
	}

	baseCtx, cancelBase := context.WithCancel(context.Background())
	defer cancelBase()
	if srv.BaseContext == nil {
		srv.BaseContext = func(net.Listener) context.Context { return baseCtx }
	}

	if onDrain != nil {
		srv.RegisterOnShutdown(onDrain)
	}

	errCh := make(chan error, 1)
	go func() {
		if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
		close(errCh)
	}()

	select {
	case <-ctx.Done():
		shutCtx, cancel := context.WithTimeout(context.Background(), timeout)
		defer cancel()
		shutErr := srv.Shutdown(shutCtx)
		if shutErr != nil {
			cancelBase()
			_ = srv.Close()
		}
		serveErr := <-errCh
		if shutErr != nil {
			return fmt.Errorf("front %s: graceful shutdown: %w", role, shutErr)
		}
		if serveErr != nil {
			return serveErr
		}
		return nil
	case err := <-errCh:
		return err
	}
}
