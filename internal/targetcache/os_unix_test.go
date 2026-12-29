//go:build unix

package targetcache

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

func TestWalkStageDirRootDescriptorRelativeAndRejectsSymlinks(t *testing.T) {
	root := t.TempDir()
	realDir := filepath.Join(root, "stage", "sub")
	fatal(t, os.MkdirAll(realDir, 0o700))
	regFile := filepath.Join(root, "regular")
	fatal(t, os.WriteFile(regFile, []byte("x"), 0o600))
	absLink := filepath.Join(root, "abs-link")
	fatal(t, os.Symlink(realDir, absLink))
	relLink := filepath.Join(root, "rel-link")
	fatal(t, os.Symlink("stage/sub", relLink))

	if err := walkStageDirRoot(root, []string{"stage", "sub"}, realDir); err != nil {
		t.Fatalf("walkStageDirRoot real dir failed: %v", err)
	}
	for _, tc := range []struct {
		name  string
		comps []string
	}{
		{"abs symlink", []string{"abs-link"}},
		{"rel symlink", []string{"rel-link"}},
		{"regular file", []string{"regular"}},
	} {
		if err := walkStageDirRoot(root, tc.comps, filepath.Join(root, tc.comps[0])); err == nil {
			t.Fatalf("walkStageDirRoot accepted %s", tc.name)
		}
	}
}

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
