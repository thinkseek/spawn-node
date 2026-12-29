//go:build linux

package cas

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

// Audit 134 P2-4: chmodRegularAtFallback (the /proc-absent fallback) must
// Fstat the reopened descriptor and verify it is still a regular file with the
// exact same (Dev, Ino) as the original O_PATH stat before calling Fchmod.
func TestChmodRegularAtFallbackVerifiesDevInoAndTypeAudit134(t *testing.T) {
	dir := t.TempDir()
	dfd, err := syscall.Open(dir, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer syscall.Close(dfd)

	// 1. Matching regular file is chmod'd to 0444.
	p := filepath.Join(dir, "reg")
	if err := os.WriteFile(p, []byte("ok"), 0o600); err != nil {
		t.Fatal(err)
	}
	var st syscall.Stat_t
	if err := syscall.Lstat(p, &st); err != nil {
		t.Fatal(err)
	}
	if err := chmodRegularAtFallback(dfd, "reg", &st, 0o444); err != nil {
		t.Fatalf("chmodRegularAtFallback(matching) = %v", err)
	}
	fi, err := os.Lstat(p)
	if err != nil || fi.Mode().Perm() != 0o444 {
		t.Fatalf("matching file mode = %v (%v), want 0444", fi.Mode().Perm(), err)
	}

	// 2. Entry swapped for a different regular file (different inode) is NOT chmod'd.
	swapped := filepath.Join(dir, "swapped")
	if err := os.WriteFile(swapped, []byte("new"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := chmodRegularAtFallback(dfd, "swapped", &st, 0o444); err != nil {
		t.Fatalf("chmodRegularAtFallback(swapped inode) = %v", err)
	}
	if fi, err := os.Lstat(swapped); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("swapped inode mode changed to %v (%v), want 0600", fi.Mode().Perm(), err)
	}

	// 3. Entry swapped for a directory is NOT chmod'd.
	sub := filepath.Join(dir, "sub")
	if err := os.Mkdir(sub, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := chmodRegularAtFallback(dfd, "sub", &st, 0o444); err != nil {
		t.Fatalf("chmodRegularAtFallback(dir) = %v", err)
	}
	if fi, err := os.Lstat(sub); err != nil || fi.Mode().Perm() != 0o700 {
		t.Fatalf("swapped dir mode changed to %v (%v), want 0700", fi.Mode().Perm(), err)
	}

	// 4. Entry swapped for a FIFO does not block and is NOT chmod'd.
	fifo := filepath.Join(dir, "pipe")
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := chmodRegularAtFallback(dfd, "pipe", &st, 0o444); err != nil {
		t.Fatalf("chmodRegularAtFallback(fifo) = %v", err)
	}
	if fi, err := os.Lstat(fifo); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("swapped fifo mode changed to %v (%v), want 0600", fi.Mode().Perm(), err)
	}

	// 5. Entry swapped for a symlink is ignored without modifying its target.
	outside := filepath.Join(t.TempDir(), "outside")
	if err := os.WriteFile(outside, []byte("target"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(dir, "link")); err != nil {
		t.Fatal(err)
	}
	if err := chmodRegularAtFallback(dfd, "link", &st, 0o444); err != nil {
		t.Fatalf("chmodRegularAtFallback(symlink) = %v", err)
	}
	if fi, err := os.Lstat(outside); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("symlink target mode changed to %v (%v), want 0600", fi.Mode().Perm(), err)
	}
}
