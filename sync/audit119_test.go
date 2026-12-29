package nodesync

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/thinkseek/spawn-node/artifacts"
	"github.com/thinkseek/spawn-node/cas"
)

// Audit 119 P2-2: nodesync.New canonicalizes a symlinked data mount root
// once so toolchains/<v> is read and advertised, while symlinks at or below
// <root>/toolchains are still rejected.
func TestNewCanonicalizesSymlinkedRootAncestorAudit119(t *testing.T) {
	base := t.TempDir()
	realRoot := filepath.Join(base, "real")
	version := filepath.Join(realRoot, "node", "toolchains", "1.82.0")
	if err := os.MkdirAll(version, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(version, toolchainRustupHomeFile), []byte("/rh\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	ext := filepath.Join(base, "ext", "2.0.0")
	if err := os.MkdirAll(ext, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(ext, toolchainRustupHomeFile), []byte("/rh\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(ext, filepath.Join(realRoot, "node", "toolchains", "2.0.0")); err != nil {
		t.Fatal(err)
	}
	// The newest recorded version is the symlinked 2.0.0 (must be skipped),
	// so the hold comes from the plain 1.82.0 below the symlinked root.
	toolchainsDir := filepath.Join(realRoot, "node", "toolchains")
	if err := cas.PushVersion(toolchainsDir, "1.82.0"); err != nil {
		t.Fatal(err)
	}
	if err := cas.PushVersion(toolchainsDir, "2.0.0"); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(base, "link")
	if err := os.Symlink(realRoot, link); err != nil {
		t.Fatal(err)
	}
	root := filepath.Join(link, "node")
	store, err := cas.Open(filepath.Join(base, "cas"))
	if err != nil {
		t.Fatal(err)
	}
	s, err := New(Config{Root: root, Store: store, Fetcher: &artifacts.Fetcher{Store: store}, Env: []string{"RUSTUP_HOME=/rh"}})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	canonReal, err := filepath.EvalSymlinks(realRoot)
	if err != nil {
		t.Fatal(err)
	}
	if want := filepath.Join(canonReal, "node"); s.cfg.Root != want {
		t.Errorf("syncer root = %q, want canonical %q", s.cfg.Root, want)
	}
	if got := s.Holds()["toolchain"]; got != "1.82.0" {
		t.Errorf("Holds[toolchain] = %q, want 1.82.0 (symlinked version dir must be skipped)", got)
	}
}

// Audit 119 P2-2: a symlinked <root>/toolchains directory itself is still
// rejected (never followed for a toolchain hold).
func TestNewRejectsSymlinkedToolchainsDirAudit119(t *testing.T) {
	base := t.TempDir()
	root := filepath.Join(base, "node")
	if err := os.MkdirAll(root, 0o700); err != nil {
		t.Fatal(err)
	}
	ext := filepath.Join(base, "ext")
	if err := os.MkdirAll(filepath.Join(ext, "1.82.0"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(ext, "1.82.0", toolchainRustupHomeFile), []byte("/rh\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(ext, filepath.Join(root, "toolchains")); err != nil {
		t.Fatal(err)
	}
	store, err := cas.Open(filepath.Join(base, "cas"))
	if err != nil {
		t.Fatal(err)
	}
	s, err := New(Config{Root: root, Store: store, Fetcher: &artifacts.Fetcher{Store: store}, Env: []string{"RUSTUP_HOME=/rh"}})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if got := s.Holds()["toolchain"]; got != "" {
		t.Errorf("Holds[toolchain] = %q, want empty for symlinked toolchains dir", got)
	}
}

// Audit 119 P2-6: a failed parent-directory sync removes the renamed stamp
// only when the path still names the file we created.
func TestWriteToolchainHomeStampRollbackSameFileAudit119(t *testing.T) {
	dir := t.TempDir()
	stamp := filepath.Join(dir, toolchainRustupHomeFile)
	old := filepath.Join(dir, "stamp-old")
	err := writeToolchainHomeStampWith(dir, "/rh", func(string) error {
		if err := os.Rename(stamp, old); err != nil {
			return err
		}
		if err := os.WriteFile(stamp, []byte("replacement\n"), 0o600); err != nil {
			return err
		}
		return errors.New("sync failed")
	})
	if err == nil || !strings.Contains(err.Error(), "sync failed") {
		t.Fatalf("stamp write = %v, want sync failed", err)
	}
	b, rerr := os.ReadFile(stamp)
	if rerr != nil || string(b) != "replacement\n" {
		t.Fatalf("rollback touched a swapped stamp: %q %v", b, rerr)
	}
	if _, lerr := os.Lstat(old); lerr != nil {
		t.Fatalf("original stamp gone: %v", lerr)
	}
}

// Audit 119 P2-6: a rollback removal error is joined with the sync error,
// never discarded.
func TestWriteToolchainHomeStampJoinsRemoveErrorAudit119(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root can remove entries from a read-only directory")
	}
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })
	err := writeToolchainHomeStampWith(dir, "/rh", func(string) error {
		if cerr := os.Chmod(dir, 0o500); cerr != nil {
			return cerr
		}
		return errors.New("sync failed")
	})
	if err == nil || !strings.Contains(err.Error(), "sync failed") ||
		!errors.Is(err, syscall.EACCES) && !errors.Is(err, os.ErrPermission) {
		t.Fatalf("stamp rollback error = %v, want sync failed joined with permission error", err)
	}
}
