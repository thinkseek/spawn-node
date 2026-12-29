package nodesync

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Audit 110 P2-8: readPlainRegular rejects a symlink at any parent
// component as well as at the file leaf (FD-relative openat walk).
func TestReadPlainRegularRejectsSymlinkParentsAudit110(t *testing.T) {
	root := t.TempDir()
	realDir := filepath.Join(root, "toolchains", "1.82.0")
	if err := os.MkdirAll(realDir, 0o700); err != nil {
		t.Fatal(err)
	}
	stamp := filepath.Join(realDir, toolchainRustupHomeFile)
	if err := os.WriteFile(stamp, []byte("/rh\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if b, err := readPlainRegular(stamp, 4096); err != nil || strings.TrimSpace(string(b)) != "/rh" {
		t.Fatalf("plain stamp read = %q, %v", b, err)
	}
	linkParent := filepath.Join(root, "link-parent")
	if err := os.Symlink(filepath.Join(root, "toolchains"), linkParent); err != nil {
		t.Fatal(err)
	}
	if _, err := readPlainRegular(filepath.Join(linkParent, "1.82.0", toolchainRustupHomeFile), 4096); err == nil || !strings.Contains(err.Error(), "symlink ancestor") {
		t.Fatalf("symlinked parent accepted: %v", err)
	}
	chLink := filepath.Join(root, "toolchains", "link-ch")
	if err := os.Symlink(realDir, chLink); err != nil {
		t.Fatal(err)
	}
	if _, err := readPlainRegular(filepath.Join(chLink, toolchainRustupHomeFile), 4096); err == nil {
		t.Fatal("symlinked toolchain version dir accepted as parent")
	}
	fileLink := filepath.Join(realDir, "stamp-link")
	if err := os.Symlink(stamp, fileLink); err != nil {
		t.Fatal(err)
	}
	if _, err := readPlainRegular(fileLink, 4096); err == nil {
		t.Fatal("symlinked stamp file accepted")
	}
	// A non-directory ancestor is rejected as well.
	regular := filepath.Join(root, "not-a-dir")
	if err := os.WriteFile(regular, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := readPlainRegular(filepath.Join(regular, "child"), 4096); err == nil {
		t.Fatal("regular file ancestor accepted")
	}
}

// Audit 110 P2-6: a failed parent-directory sync removes the just-renamed
// toolchain stamp instead of leaving it on disk.
func TestWriteToolchainHomeStampRollsBackOnSyncFailureAudit110(t *testing.T) {
	dir := t.TempDir()
	stamp := filepath.Join(dir, toolchainRustupHomeFile)
	if err := writeToolchainHomeStampWith(dir, "/rh", func(string) error { return errors.New("sync failed") }); err == nil || !strings.Contains(err.Error(), "sync failed") {
		t.Fatalf("stamp write with failing sync = %v, want sync failed", err)
	}
	if _, err := os.Lstat(stamp); !os.IsNotExist(err) {
		t.Fatalf("stamp left on disk after sync failure: %v", err)
	}
	if ents, err := os.ReadDir(dir); err != nil || len(ents) != 0 {
		t.Fatalf("stamp dir not empty after rollback: %v %v", ents, err)
	}
	synced := false
	if err := writeToolchainHomeStampWith(dir, "/rh", func(d string) error {
		synced = true
		if d != dir {
			t.Errorf("sync dir = %q, want %q", d, dir)
		}
		return nil
	}); err != nil || !synced {
		t.Fatalf("stamp write with good sync: err=%v synced=%v", err, synced)
	}
	if b, err := os.ReadFile(stamp); err != nil || strings.TrimSpace(string(b)) != "/rh" {
		t.Fatalf("stamp = %q (%v), want /rh", b, err)
	}
}
