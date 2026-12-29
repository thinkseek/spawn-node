package cas_test

import (
	"io/fs"
	"os"
	"path/filepath"
	"syscall"
	"testing"

	"github.com/thinkseek/spawn-node/cas"
)

// Audit 119 P2-3: MakeReadOnly walks deep trees iteratively with O(1)
// live descriptors, succeeding under a low FD limit where a recursive
// depth-FD walk would hit EMFILE.
func TestMakeReadOnlyDeepTreeLowFDLimitAudit119(t *testing.T) {
	root := t.TempDir()
	t.Cleanup(func() { _ = cas.RemoveTree(root) })
	const depth = 400
	cur := root
	for range depth {
		cur = filepath.Join(cur, "d")
		if err := os.Mkdir(cur, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	leaf := filepath.Join(cur, "leaf")
	if err := os.WriteFile(leaf, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	var old syscall.Rlimit
	if err := syscall.Getrlimit(syscall.RLIMIT_NOFILE, &old); err == nil && old.Cur > 256 {
		lim := syscall.Rlimit{Cur: 256, Max: old.Max}
		if syscall.Setrlimit(syscall.RLIMIT_NOFILE, &lim) == nil {
			defer syscall.Setrlimit(syscall.RLIMIT_NOFILE, &old)
		}
	}
	if err := cas.MakeReadOnly(root); err != nil {
		t.Fatalf("MakeReadOnly deep tree: %v", err)
	}
	dirs := 0
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		fi, err := d.Info()
		if err != nil {
			return err
		}
		if d.IsDir() {
			dirs++
			if fi.Mode().Perm() != 0o555 {
				t.Errorf("%s mode = %04o, want 0555", p, fi.Mode().Perm())
			}
		} else if p == leaf && fi.Mode().Perm() != 0o444 {
			t.Errorf("%s mode = %04o, want 0444", p, fi.Mode().Perm())
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if dirs != depth+1 {
		t.Fatalf("walked %d dirs, want %d", dirs, depth+1)
	}
}

// Audit 119 P2-4: a regular file with no read permission (0200/0000) is
// still set to 0444 through the pinned O_PATH handling.
func TestMakeReadOnlyUnreadableRegularFilesAudit119(t *testing.T) {
	root := t.TempDir()
	t.Cleanup(func() { _ = cas.RemoveTree(root) })
	for name, mode := range map[string]os.FileMode{"m200": 0o200, "m000": 0o000} {
		p := filepath.Join(root, name)
		if err := os.WriteFile(p, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(p, mode); err != nil {
			t.Fatal(err)
		}
	}
	if err := cas.MakeReadOnly(root); err != nil {
		t.Fatalf("MakeReadOnly: %v", err)
	}
	for _, name := range []string{"m200", "m000"} {
		fi, err := os.Lstat(filepath.Join(root, name))
		if err != nil {
			t.Fatal(err)
		}
		if fi.Mode().Perm() != 0o444 {
			t.Errorf("%s mode = %04o, want 0444", name, fi.Mode().Perm())
		}
	}
}

// Audit 119 P2-5: symlinks (file and directory) are skipped without
// following, leaving their targets outside untouched.
func TestMakeReadOnlySkipsSymlinksAudit119(t *testing.T) {
	root := t.TempDir()
	t.Cleanup(func() { _ = cas.RemoveTree(root) })
	outsideDir := t.TempDir()
	outsideFile := filepath.Join(outsideDir, "victim")
	if err := os.WriteFile(outsideFile, []byte("keep"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(outsideFile, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(outsideDir, 0o755); err != nil {
		t.Fatal(err)
	}
	fileLink := filepath.Join(root, "file-link")
	dirLink := filepath.Join(root, "dir-link")
	if err := os.Symlink(outsideFile, fileLink); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outsideDir, dirLink); err != nil {
		t.Fatal(err)
	}
	if err := cas.MakeReadOnly(root); err != nil {
		t.Fatalf("MakeReadOnly: %v", err)
	}
	for p, want := range map[string]os.FileMode{outsideDir: 0o755, outsideFile: 0o644} {
		fi, err := os.Lstat(p)
		if err != nil {
			t.Fatal(err)
		}
		if fi.Mode().Perm() != want {
			t.Errorf("%s mode = %04o, want %04o", p, fi.Mode().Perm(), want)
		}
	}
	for _, link := range []string{fileLink, dirLink} {
		fi, err := os.Lstat(link)
		if err != nil || fi.Mode()&os.ModeSymlink == 0 {
			t.Errorf("symlink %s changed: %v %v", link, fi, err)
		}
	}
}
