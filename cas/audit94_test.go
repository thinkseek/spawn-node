package cas_test

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/thinkseek/spawn-node/cas"
)

// Audit 94 P2-7: MakeReadOnly refuses a symlinked root and never chmods
// the directory it points at.
func TestMakeReadOnlyRejectsSymlinkRootAudit94(t *testing.T) {
	target := t.TempDir()
	file := filepath.Join(target, "f")
	if err := os.WriteFile(file, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(file, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(target, 0o755); err != nil {
		t.Fatal(err)
	}
	linkBase := t.TempDir()
	link := filepath.Join(linkBase, "root-link")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	if err := cas.MakeReadOnly(link); err == nil {
		t.Fatal("MakeReadOnly accepted a symlinked root")
	}
	if fi, err := os.Lstat(file); err != nil || fi.Mode().Perm() != 0o644 {
		t.Fatalf("MakeReadOnly followed symlink and changed file mode: %v %v", fi.Mode().Perm(), err)
	}
	if fi, err := os.Lstat(target); err != nil || fi.Mode().Perm() != 0o755 {
		t.Fatalf("MakeReadOnly followed symlink and changed dir mode: %v %v", fi.Mode().Perm(), err)
	}
	// A real directory is still frozen.
	if err := cas.MakeReadOnly(target); err != nil {
		t.Fatalf("MakeReadOnly plain dir: %v", err)
	}
	if fi, err := os.Lstat(file); err != nil || fi.Mode().Perm() != 0o444 {
		t.Fatalf("plain dir file mode = %v (%v), want 0444", fi.Mode().Perm(), err)
	}
	t.Cleanup(func() { _ = os.Chmod(target, 0o755) })
}
