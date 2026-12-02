package safedir

import (
	"os"
	"path/filepath"
	"testing"
)

// Review rounds 32 (P1-2) and 33 (P1): on Linux the mount of an opened directory is
// read through its descriptor (/proc/self/fdinfo mnt_id): two
// directories of one filesystem share it, /proc (another mount) has its
// own.
func TestOpenedFSReadsMountID(t *testing.T) {
	open := func(p string) FSID {
		t.Helper()
		r, err := os.OpenRoot(p)
		if err != nil {
			t.Fatal(err)
		}
		defer r.Close()
		id, err := OpenedFS(p, r)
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
	if a.Mnt == 0 || a != b {
		t.Fatalf("one filesystem: %+v %+v", a, b)
	}
	if p := open("/proc"); p.Mnt == a.Mnt {
		t.Fatalf("/proc shares the mount of %s: %+v", dir, p)
	}
}
