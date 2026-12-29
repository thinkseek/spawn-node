package nodesync

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/thinkseek/spawn-node/cas"
)

// Audit 94 P2-6: version holds reject symlinked version directories, their
// node_modules, their kind directories and symlinked toolchain stamps.
func TestVersionSymlinkHardeningAudit94(t *testing.T) {
	s, _, root := setup(t)
	w := strings.Repeat("a", 64)
	webRoot := filepath.Join(root, "web-deps")
	outside := t.TempDir()
	if err := os.MkdirAll(filepath.Join(outside, "node_modules"), 0o755); err != nil {
		t.Fatal(err)
	}
	versionDir := filepath.Join(webRoot, w)
	if err := os.Symlink(outside, versionDir); err != nil {
		t.Fatal(err)
	}
	if s.Has("web_lock", w) || s.Holds()["web_lock"] == w {
		t.Fatal("symlinked web version advertised as held")
	}
	if err := os.Remove(versionDir); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(versionDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(outside, "node_modules"), filepath.Join(versionDir, "node_modules")); err != nil {
		t.Fatal(err)
	}
	if s.Has("web_lock", w) || s.Holds()["web_lock"] == w {
		t.Fatal("symlinked node_modules advertised as held")
	}
	if err := os.Remove(filepath.Join(versionDir, "node_modules")); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(versionDir, "node_modules"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := cas.PushVersion(webRoot, w); err != nil {
		t.Fatal(err)
	}
	if !s.Has("web_lock", w) || s.Holds()["web_lock"] != w {
		t.Fatalf("plain web version not held: Has=%v Holds=%v", s.Has("web_lock", w), s.Holds())
	}
	// A symlinked kind directory is never a plain version store.
	if err := os.Rename(webRoot, webRoot+".real"); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(webRoot+".real", webRoot); err != nil {
		t.Fatal(err)
	}
	if s.Has("web_lock", w) || s.Holds()["web_lock"] == w {
		t.Fatal("symlinked web-deps store advertised as held")
	}

	// Toolchains: symlinked version dir, symlinked stamp and symlinked
	// toolchains store are all rejected.
	root2 := t.TempDir()
	active := filepath.Join(t.TempDir(), "rustup-home")
	s2 := newEnvSyncer(t, root2, toolchainSyncConfig(active))
	const ch = "1.82.0"
	realCh := filepath.Join(t.TempDir(), "real-ch")
	if err := os.MkdirAll(realCh, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(realCh, toolchainRustupHomeFile), []byte(active+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	chDir := filepath.Join(root2, "toolchains", ch)
	if err := os.Symlink(realCh, chDir); err != nil {
		t.Fatal(err)
	}
	if s2.Holds()["toolchain"] != "" || s2.Has("toolchain", ch) {
		t.Fatal("symlinked toolchain version advertised as held")
	}
	if err := os.Remove(chDir); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(chDir, 0o700); err != nil {
		t.Fatal(err)
	}
	stamp := filepath.Join(chDir, toolchainRustupHomeFile)
	realStamp := filepath.Join(t.TempDir(), "stamp")
	if err := os.WriteFile(realStamp, []byte(active+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(realStamp, stamp); err != nil {
		t.Fatal(err)
	}
	if s2.Holds()["toolchain"] != "" || s2.Has("toolchain", ch) {
		t.Fatal("symlinked toolchain stamp advertised as held")
	}
	if err := os.Remove(stamp); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(stamp, []byte(active+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := cas.PushVersion(filepath.Join(root2, "toolchains"), ch); err != nil {
		t.Fatal(err)
	}
	if s2.Holds()["toolchain"] != ch || !s2.Has("toolchain", ch) {
		t.Fatalf("plain toolchain not held: Holds=%v Has=%v", s2.Holds(), s2.Has("toolchain", ch))
	}
	tcRoot := filepath.Join(root2, "toolchains")
	if err := os.Rename(tcRoot, tcRoot+".real"); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(tcRoot+".real", tcRoot); err != nil {
		t.Fatal(err)
	}
	if s2.Holds()["toolchain"] != "" || s2.Has("toolchain", ch) {
		t.Fatal("symlinked toolchains store advertised as held")
	}
}

// Audit 94 P2-7: a transient MakeReadOnly failure never deletes an
// already-existing complete version directory.
func TestMakeReadOnlyFailureKeepsExistingVersionAudit94(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root can read mode-0000 directories")
	}
	s, _, root := setup(t)
	webRoot := filepath.Join(root, "web-deps")
	w := strings.Repeat("b", 64)
	vd := filepath.Join(webRoot, w)
	nm := filepath.Join(vd, "node_modules")
	locked := filepath.Join(nm, "locked")
	marker := filepath.Join(nm, "marker")
	if err := os.MkdirAll(locked, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(marker, []byte("live\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(locked, 0o000); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(locked, 0o755) })
	if found, err := s.promoteExisting("web-deps", w); err == nil || found {
		t.Fatalf("promoteExisting with unreadable tree = (%v, %v), want error", found, err)
	}
	if _, err := os.Lstat(vd); err != nil {
		t.Fatalf("existing version deleted by promoteExisting failure: %v", err)
	}
	staging, err := os.MkdirTemp(webRoot, ".staging-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cas.RemoveTree(staging) })
	if err := os.MkdirAll(filepath.Join(staging, "node_modules"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := s.install("web-deps", staging, w); err == nil {
		t.Fatal("install with unreadable existing version succeeded")
	}
	if _, err := os.Lstat(vd); err != nil {
		t.Fatalf("existing version deleted by install failure: %v", err)
	}
	if b, err := os.ReadFile(marker); err != nil || string(b) != "live\n" {
		t.Fatalf("existing version content lost: %q (%v)", b, err)
	}
}
