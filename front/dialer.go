// Package front implements the CGO_ENABLED=0 pure-stdlib HTTP edge server
// (`spawn-node front --serve edge`) communicating with local Rust `spawn serve --ipc`
// strictly over a mutually UID-authenticated UNIX domain socket (`core.sock`).
package front

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"syscall"
	"time"
)

const (
	// CoreIdleConnTimeout is strictly less than Rust core's 60s idle timeout
	// (`docs/api.md#local-ipc-v1` §2) to avoid half-closed keep-alive races.
	CoreIdleConnTimeout = 30 * time.Second
	// CoreDialTimeout bounds each UNIX socket dial attempt.
	CoreDialTimeout = 5 * time.Second
)

// ValidateCoreSocket checks that core.sock exists, is not a symlink, is a
// UNIX domain socket owned by the current effective UID, and has zero group or
// world permission bits (`mode & 0o077 == 0`).
func ValidateCoreSocket(path string) error {
	if path == "" {
		return errors.New("front: core socket path is empty")
	}
	fi, err := os.Lstat(path)
	if err != nil {
		return fmt.Errorf("front: lstat core socket %s: %w", path, err)
	}
	mode := fi.Mode()
	if mode&os.ModeSymlink != 0 {
		return fmt.Errorf("front: refusing symlink core socket %s", path)
	}
	if mode&os.ModeSocket == 0 {
		return fmt.Errorf("front: %s is not a unix socket", path)
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return fmt.Errorf("front: stat metadata unavailable for %s", path)
	}
	euid := uint32(os.Geteuid())
	if st.Uid != euid {
		return fmt.Errorf("front: core socket %s uid %d does not match euid %d", path, st.Uid, euid)
	}
	if perm := mode.Perm(); perm&0o077 != 0 {
		return fmt.Errorf("front: insecure core socket %s mode %04o (group/world bits set)", path, perm)
	}
	return nil
}

// NewCoreTransport constructs an HTTP/1.1-over-UDS transport targeting sockPath.
// Every physical dial re-validates Lstat ownership and 0600 permissions before
// connecting, and keeps IdleConnTimeout=30s below Rust core's 60s timeout.
func NewCoreTransport(sockPath string) *http.Transport {
	dialer := &net.Dialer{Timeout: CoreDialTimeout}
	return &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			if err := ValidateCoreSocket(sockPath); err != nil {
				return nil, err
			}
			return dialer.DialContext(ctx, "unix", sockPath)
		},
		IdleConnTimeout:       CoreIdleConnTimeout,
		MaxIdleConns:          64,
		MaxIdleConnsPerHost:   64,
		DisableCompression:    true,
		ForceAttemptHTTP2:     false,
		ResponseHeaderTimeout: 30 * time.Second,
	}
}
