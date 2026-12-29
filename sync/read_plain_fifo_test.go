//go:build linux || darwin || freebsd || netbsd || openbsd || dragonfly

package nodesync

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

func TestReadPlainRegularRootRejectsFIFOWithoutBlocking(t *testing.T) {
	root := t.TempDir()
	fifo := filepath.Join(root, "fifo")
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Fatal(err)
	}

	doneAnc := make(chan error, 1)
	go func() {
		_, err := readPlainRegularRoot(root, []string{"fifo"}, "leaf", filepath.Join(fifo, "leaf"), 4096)
		doneAnc <- err
	}()
	select {
	case err := <-doneAnc:
		if err == nil {
			t.Fatalf("readPlainRegularRoot accepted FIFO ancestor")
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("readPlainRegularRoot blocked on FIFO ancestor")
	}

	r, err := os.OpenRoot(root)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()

	doneOpenRoot := make(chan error, 1)
	go func() {
		next, err := r.OpenRoot("fifo/.")
		if next != nil {
			next.Close()
		}
		doneOpenRoot <- err
	}()
	select {
	case err := <-doneOpenRoot:
		if err == nil {
			t.Fatalf("OpenRoot(\"fifo/.\") accepted FIFO")
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("OpenRoot(\"fifo/.\") blocked on FIFO")
	}

	doneLeaf := make(chan error, 1)
	go func() {
		_, err := readPlainRegularRoot(root, nil, "fifo", fifo, 4096)
		doneLeaf <- err
	}()
	select {
	case err := <-doneLeaf:
		if err == nil {
			t.Fatalf("readPlainRegularRoot accepted FIFO leaf")
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("readPlainRegularRoot blocked on FIFO leaf")
	}

	type openFileRes struct {
		err     error
		regular bool
	}
	doneOpenFile := make(chan openFileRes, 1)
	go func() {
		f, err := r.OpenFile("fifo", os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
		if err != nil {
			doneOpenFile <- openFileRes{err: err}
			return
		}
		defer f.Close()
		fi, serr := f.Stat()
		if serr != nil {
			doneOpenFile <- openFileRes{err: serr}
			return
		}
		doneOpenFile <- openFileRes{regular: fi.Mode().IsRegular()}
	}()
	select {
	case res := <-doneOpenFile:
		if res.err == nil && res.regular {
			t.Fatalf("OpenFile(\"fifo\") reported regular file")
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("OpenFile(\"fifo\") blocked on FIFO")
	}
}
