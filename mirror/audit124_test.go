package mirror

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// Audit 124 P2-1: a regular file named web/ has no lockfile and must be
// treated as lockfile absence (ENOTDIR), not an error.
func TestDetectWebLockRegularFileWebAudit124(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "web"), []byte("not a directory"), 0o644); err != nil {
		t.Fatal(err)
	}
	name, sha, err := detectWebLock(dir)
	if err != nil || name != "" || sha != "" {
		t.Fatalf("detectWebLock(regular file web) = (%q, %q, %v), want absence", name, sha, err)
	}
}

// Audit 124 P2-1: a FIFO or symlink at web/ or at the lockfile path is
// rejected without blocking or following the link.
func TestReadWebLockRejectsFIFOAndSymlinkAudit124(t *testing.T) {
	base := t.TempDir()
	outside := filepath.Join(base, "outside.json")
	if err := os.WriteFile(outside, []byte(`{"lockfileVersion":3}`), 0o644); err != nil {
		t.Fatal(err)
	}

	// FIFO where a lockfile is expected: rejected quickly, never blocks.
	dirFifoFile := filepath.Join(base, "ctl-fifo-file")
	if err := os.MkdirAll(filepath.Join(dirFifoFile, "web"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(filepath.Join(dirFifoFile, "web", "package-lock.json"), 0o644); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		_, _, err := detectWebLock(dirFifoFile)
		done <- err
	}()
	select {
	case err := <-done:
		if err == nil || !strings.Contains(err.Error(), "regular") {
			t.Fatalf("detectWebLock(FIFO lockfile) = %v, want regular-file refusal", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("detectWebLock blocked on a FIFO lockfile")
	}

	// FIFO named web: rejected without blocking.
	dirFifoWeb := filepath.Join(base, "ctl-fifo-web")
	if err := os.MkdirAll(dirFifoWeb, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(filepath.Join(dirFifoWeb, "web"), 0o644); err != nil {
		t.Fatal(err)
	}
	done = make(chan error, 1)
	go func() {
		_, _, err := detectWebLock(dirFifoWeb)
		done <- err
	}()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("detectWebLock(FIFO web) succeeded, want refusal")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("detectWebLock blocked on a FIFO web entry")
	}

	// Symlink web directory and symlink lockfile both fail closed.
	dirSymWeb := filepath.Join(base, "ctl-sym-web")
	if err := os.MkdirAll(dirSymWeb, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Dir(outside), filepath.Join(dirSymWeb, "web")); err != nil {
		t.Fatal(err)
	}
	if _, _, err := detectWebLock(dirSymWeb); err == nil {
		t.Fatal("detectWebLock accepted symlinked web directory")
	}
	dirSymFile := filepath.Join(base, "ctl-sym-file")
	if err := os.MkdirAll(filepath.Join(dirSymFile, "web"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(dirSymFile, "web", "package-lock.json")); err != nil {
		t.Fatal(err)
	}
	if _, _, err := detectWebLock(dirSymFile); err == nil {
		t.Fatal("detectWebLock accepted symlinked lockfile")
	}
}
