//go:build linux || darwin || freebsd || netbsd || openbsd || dragonfly

package targetcache

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

func TestWalkStageDirRootRejectsFIFOWithoutBlocking(t *testing.T) {
	root := t.TempDir()
	fifo := filepath.Join(root, "fifo")
	fatal(t, syscall.Mkfifo(fifo, 0o600))

	doneWalk := make(chan error, 1)
	go func() {
		doneWalk <- walkStageDirRoot(root, []string{"fifo"}, fifo)
	}()
	select {
	case err := <-doneWalk:
		if err == nil {
			t.Fatalf("walkStageDirRoot accepted FIFO")
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("walkStageDirRoot blocked on FIFO")
	}

	r, err := os.OpenRoot(root)
	fatal(t, err)
	defer r.Close()

	doneOpen := make(chan error, 1)
	go func() {
		next, err := r.OpenRoot("fifo/.")
		if next != nil {
			next.Close()
		}
		doneOpen <- err
	}()
	select {
	case err := <-doneOpen:
		if err == nil {
			t.Fatalf("OpenRoot(\"fifo/.\") accepted FIFO")
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("OpenRoot(\"fifo/.\") blocked on FIFO")
	}
}
