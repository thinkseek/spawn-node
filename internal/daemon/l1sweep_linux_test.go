package daemon

import (
	"os"
	"path/filepath"
	"testing"
)

// Review round 32 (P1-2): on Linux the mount of an opened directory is
// read through its descriptor (/proc/self/fdinfo mnt_id): two
// directories of one filesystem share it, /proc (another mount) has its
// own.
func TestOpenedFSReadsMountID(t *testing.T) {
	open := func(p string) fsID {
		t.Helper()
		r, err := os.OpenRoot(p)
		if err != nil {
			t.Fatal(err)
		}
		defer r.Close()
		id, err := openedFS(p, r)
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	dir := t.TempDir()
	sub := filepath.Join(dir, "sub")
	if err := os.Mkdir(sub, 0o700); err != nil {
		t.Fatal(err)
	}
	a, b := open(dir), open(sub)
	if a.mnt == 0 || a != b {
		t.Fatalf("one filesystem: %+v %+v", a, b)
	}
	if p := open("/proc"); p.mnt == a.mnt {
		t.Fatalf("/proc shares the mount of %s: %+v", dir, p)
	}
}
