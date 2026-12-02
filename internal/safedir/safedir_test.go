package safedir

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func mkfile(t *testing.T, p, body string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
}

// RemovePath removes a whole tree, a symlink in it as a link (never what
// it points at); one not there, or below a parent not there, is nothing
// to do; "/" and "." are refused.
func TestRemovePathRemovesTree(t *testing.T) {
	root := t.TempDir()
	outside := filepath.Join(root, "outside", "keep")
	mkfile(t, outside, "x")
	dir := filepath.Join(root, "job")
	mkfile(t, filepath.Join(dir, "out", "a"), "a")
	mkfile(t, filepath.Join(dir, "l1", "tmp", "b"), "b")
	if err := os.Symlink(filepath.Dir(outside), filepath.Join(dir, "link")); err != nil {
		t.Fatal(err)
	}
	if err := RemovePath(dir, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(dir); !os.IsNotExist(err) {
		t.Fatalf("left: %v", err)
	}
	if b, err := os.ReadFile(outside); err != nil || string(b) != "x" {
		t.Fatalf("followed a link: %q %v", b, err)
	}
	for _, p := range []string{dir, filepath.Join(root, "gone", "job")} {
		if err := RemovePath(p, nil); err != nil {
			t.Fatalf("%s: %v", p, err)
		}
	}
	for _, p := range []string{"/", ".", ""} {
		if err := RemovePath(p, nil); err == nil {
			t.Fatalf("%q removed", p)
		}
	}
}

// RemovePath never descends into a directory on another filesystem or
// mount (another device; a bind mount: the same device, another mount):
// its contents stay, it stays, the rest goes, and the error says so.
func TestRemovePathStopsAtMounts(t *testing.T) {
	for _, other := range []FSID{{Dev: 2, Mnt: 1}, {Dev: 1, Mnt: 2}} {
		root := t.TempDir()
		dir := filepath.Join(root, "job")
		mnt := filepath.Join(dir, "l1", "mnt")
		mkfile(t, filepath.Join(mnt, "data"), "the mount's")
		mkfile(t, filepath.Join(dir, "out", "a"), "a")
		fsOf := func(p string, _ *os.Root) (FSID, error) {
			if p == mnt || strings.HasPrefix(p, mnt+"/") {
				return other, nil
			}
			return FSID{Dev: 1, Mnt: 1}, nil
		}
		if err := RemovePath(dir, fsOf); err == nil || !strings.Contains(err.Error(), "another filesystem or mount") {
			t.Fatalf("%+v: %v", other, err)
		}
		if b, err := os.ReadFile(filepath.Join(mnt, "data")); err != nil || string(b) != "the mount's" {
			t.Fatalf("%+v: crossed into the mount: %q %v", other, b, err)
		}
		if _, err := os.Lstat(filepath.Join(dir, "out")); !os.IsNotExist(err) {
			t.Fatalf("%+v: the rest left: %v", other, err)
		}
	}
}

// OpenSameFS refuses a symlink, a non-directory, and a directory on
// another filesystem or mount.
func TestOpenSameFS(t *testing.T) {
	root := t.TempDir()
	mkfile(t, filepath.Join(root, "file"), "x")
	if err := os.Mkdir(filepath.Join(root, "dir"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(root, "dir"), filepath.Join(root, "link")); err != nil {
		t.Fatal(err)
	}
	pr, err := os.OpenRoot(root)
	if err != nil {
		t.Fatal(err)
	}
	defer pr.Close()
	want, err := OpenedFS(root, pr)
	if err != nil {
		t.Fatal(err)
	}
	if r, err := OpenSameFS(pr, "dir", filepath.Join(root, "dir"), want, nil); err != nil {
		t.Fatal(err)
	} else {
		r.Close()
	}
	for _, name := range []string{"file", "link", "absent"} {
		if r, err := OpenSameFS(pr, name, filepath.Join(root, name), want, nil); err == nil {
			r.Close()
			t.Errorf("%s opened", name)
		}
	}
	other := func(string, *os.Root) (FSID, error) { return FSID{Dev: want.Dev, Mnt: want.Mnt + 1}, nil }
	if r, err := OpenSameFS(pr, "dir", filepath.Join(root, "dir"), want, other); err == nil {
		r.Close()
		t.Error("another mount opened")
	}
}

// R33: a read-only tree (cas.MakeReadOnly: 0o555 directories, 0o444
// files) on the same filesystem and mount is removed whole; a directory
// on another (another device; a bind mount), read-only or writable, is
// never made writable, descended into or removed: its mode and contents
// stay as they were.
func TestRemovePathReadOnlyTreeOnlyOnItsMount(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "job")
	mkfile(t, filepath.Join(dir, "out", "deep", "a"), "a")
	mkfile(t, filepath.Join(dir, "b"), "b")
	readOnly(t, dir)
	if err := RemovePath(dir, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(dir); !os.IsNotExist(err) {
		t.Fatalf("read-only tree left: %v", err)
	}
	for _, other := range []FSID{{Dev: 2, Mnt: 1}, {Dev: 1, Mnt: 2}} {
		for _, mode := range []os.FileMode{0o555, 0o755} {
			root := t.TempDir()
			dir := filepath.Join(root, "job")
			mnt := filepath.Join(dir, "l1", "mnt")
			mkfile(t, filepath.Join(mnt, "sub", "data"), "the mount's")
			mkfile(t, filepath.Join(dir, "out", "a"), "a")
			readOnly(t, filepath.Join(dir, "out"))
			for _, d := range []string{filepath.Join(mnt, "sub"), mnt} {
				if err := os.Chmod(d, mode); err != nil {
					t.Fatal(err)
				}
			}
			fsOf := func(p string, _ *os.Root) (FSID, error) {
				if p == mnt || strings.HasPrefix(p, mnt+"/") {
					return other, nil
				}
				return FSID{Dev: 1, Mnt: 1}, nil
			}
			if err := RemovePath(dir, fsOf); err == nil || !strings.Contains(err.Error(), "another filesystem or mount") {
				t.Fatalf("%+v %v: %v", other, mode, err)
			}
			for _, d := range []string{mnt, filepath.Join(mnt, "sub")} {
				if fi, err := os.Lstat(d); err != nil || fi.Mode().Perm() != mode {
					t.Fatalf("%+v %v: %s changed: %v %v", other, mode, d, fi, err)
				}
			}
			if b, err := os.ReadFile(filepath.Join(mnt, "sub", "data")); err != nil || string(b) != "the mount's" {
				t.Fatalf("%+v %v: crossed into the mount: %q %v", other, mode, b, err)
			}
			if _, err := os.Lstat(filepath.Join(dir, "out")); !os.IsNotExist(err) {
				t.Fatalf("%+v %v: the read-only rest left: %v", other, mode, err)
			}
			_ = os.Chmod(filepath.Join(mnt, "sub"), 0o700)
			_ = os.Chmod(mnt, 0o700)
		}
	}
}

// readOnly sets every directory under root 0o555 and every file 0o444
// (deepest first), as cas.MakeReadOnly does.
func readOnly(t *testing.T, root string) {
	t.Helper()
	var dirs []string
	err := filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			dirs = append(dirs, p)
			return nil
		}
		return os.Chmod(p, 0o444)
	})
	if err != nil {
		t.Fatal(err)
	}
	for i := len(dirs) - 1; i >= 0; i-- {
		if err := os.Chmod(dirs[i], 0o555); err != nil {
			t.Fatal(err)
		}
	}
}
