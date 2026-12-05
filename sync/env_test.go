package nodesync

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/thinkseek/spawn-node/artifacts"
	"github.com/thinkseek/spawn-node/cas"
)

// newEnvSyncer builds a Syncer over a fresh temp root with a real CAS store
// and a non-nil fetcher, which New requires but never touches while
// constructing the environment.
func newEnvSyncer(t *testing.T, root string, cfg Config) *Syncer {
	t.Helper()
	store, err := cas.Open(filepath.Join(root, "cas"))
	if err != nil {
		t.Fatalf("cas.Open: %v", err)
	}
	cfg.Root = root
	if cfg.Store == nil {
		cfg.Store = store
	}
	if cfg.Fetcher == nil {
		cfg.Fetcher = &artifacts.Fetcher{}
	}
	s, err := New(cfg)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	t.Cleanup(func() { cas.RemoveTree(root) })
	return s
}

// envMap parses "KEY=VALUE" entries into a map.
func envMap(t *testing.T, env []string) map[string]string {
	t.Helper()
	m := make(map[string]string, len(env))
	for _, entry := range env {
		key, value, ok := strings.Cut(entry, "=")
		if !ok {
			t.Fatalf("malformed environment entry %q", entry)
		}
		m[key] = value
	}
	return m
}

// countKey reports how many entries set key (entries are "KEY=...").
func countKey(env []string, key string) int {
	prefix := key + "="
	n := 0
	for _, entry := range env {
		if strings.HasPrefix(entry, prefix) {
			n++
		}
	}
	return n
}

// With no explicit Env, New inherits exactly the documented safe allowlist
// and never forwards database URLs or credentials from the process.
func TestNewEnvDefaultAllowlist(t *testing.T) {
	root := t.TempDir()
	t.Setenv("PATH", "/usr/local/bin:/usr/bin:/bin")
	t.Setenv("HOME", "/home/node")
	t.Setenv("LANG", "C.UTF-8")
	t.Setenv("TMPDIR", "/var/tmp/spawn-test")
	t.Setenv("RUSTUP_HOME", "/data00/spawn-toolchain/rustup")
	t.Setenv("CARGO_HOME", "/data00/spawn-toolchain/cargo")
	// Daemon-only and secret variables that must stay out of sync commands.
	t.Setenv("SPAWN_DATABASE_URL", "postgres://node:secret@db.internal:5432/spawn")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "AKIAEXAMPLESECRETKEY")
	t.Setenv("SPAWN_NODE_API_TOKEN", "tok-daemon-only")

	s := newEnvSyncer(t, root, Config{})
	got := envMap(t, s.cfg.Env)

	want := map[string]string{
		"PATH":        "/usr/local/bin:/usr/bin:/bin",
		"HOME":        "/home/node",
		"LANG":        "C.UTF-8",
		"TMPDIR":      "/var/tmp/spawn-test",
		"RUSTUP_HOME": "/data00/spawn-toolchain/rustup",
		"CARGO_HOME":  "/data00/spawn-toolchain/cargo",
	}
	for key, value := range want {
		if got[key] != value {
			t.Errorf("Env[%s] = %q, want %q; full env %v", key, got[key], value, s.cfg.Env)
		}
	}
	for _, secret := range []string{"SPAWN_DATABASE_URL", "AWS_SECRET_ACCESS_KEY", "SPAWN_NODE_API_TOKEN"} {
		if _, leaked := got[secret]; leaked {
			t.Errorf("secret/daemon variable %s leaked into sync env: %v", secret, s.cfg.Env)
		}
	}
	if len(s.cfg.Env) != len(want) {
		t.Errorf("default env has %d entries %v, want exactly the %d allowlisted", len(s.cfg.Env), s.cfg.Env, len(want))
	}
	if n := countKey(s.cfg.Env, "RUSTUP_HOME"); n != 1 {
		t.Errorf("RUSTUP_HOME entries = %d, want exactly 1: %v", n, s.cfg.Env)
	}
}

// RustupHome wins over an inherited RUSTUP_HOME and over any RUSTUP_HOME in
// a caller-supplied Env; the caller's slice is copied and never mutated, and
// duplicate RUSTUP_HOME entries collapse to the single override.
func TestNewEnvRustupHomeOverride(t *testing.T) {
	root := t.TempDir()
	t.Setenv("RUSTUP_HOME", "/inherited/rustup")
	t.Setenv("CARGO_HOME", "/inherited/cargo")

	// Overrides the value inherited from the process environment.
	s := newEnvSyncer(t, root, Config{RustupHome: "/configured/rustup"})
	got := envMap(t, s.cfg.Env)
	if got["RUSTUP_HOME"] != "/configured/rustup" {
		t.Fatalf("inherited RUSTUP_HOME not overridden: %v", s.cfg.Env)
	}
	if n := countKey(s.cfg.Env, "RUSTUP_HOME"); n != 1 {
		t.Fatalf("got %d RUSTUP_HOME entries, want 1: %v", n, s.cfg.Env)
	}
	if got["CARGO_HOME"] != "/inherited/cargo" {
		t.Errorf("unrelated allowlisted CARGO_HOME not inherited: %q", got["CARGO_HOME"])
	}

	// Overrides the caller's entry (and collapses a duplicate), without
	// touching the caller's slice.
	root2 := t.TempDir()
	caller := []string{
		"PATH=/usr/bin:/bin",
		"HOME=/caller-home",
		"RUSTUP_HOME=/caller-rustup",
		"RUSTUP_HOME=/duplicate-rustup",
		"CARGO_HOME=/caller-cargo",
	}
	callerBefore := append([]string(nil), caller...)
	s2 := newEnvSyncer(t, root2, Config{Env: caller, RustupHome: "/configured/rustup"})
	got2 := envMap(t, s2.cfg.Env)
	if got2["RUSTUP_HOME"] != "/configured/rustup" {
		t.Fatalf("caller RUSTUP_HOME not overridden: %v", s2.cfg.Env)
	}
	if n := countKey(s2.cfg.Env, "RUSTUP_HOME"); n != 1 {
		t.Fatalf("output has %d RUSTUP_HOME entries, want 1: %v", n, s2.cfg.Env)
	}
	for key, want := range map[string]string{
		"PATH":       "/usr/bin:/bin",
		"HOME":       "/caller-home",
		"CARGO_HOME": "/caller-cargo",
	} {
		if got2[key] != want {
			t.Errorf("caller entry %s = %q, want %q; env %v", key, got2[key], want, s2.cfg.Env)
		}
	}
	if len(caller) != len(callerBefore) {
		t.Fatalf("caller slice length changed: %d vs %d", len(caller), len(callerBefore))
	}
	for i := range caller {
		if caller[i] != callerBefore[i] {
			t.Fatalf("caller Env mutated at index %d: %q, want %q", i, caller[i], callerBefore[i])
		}
	}
	if n := countKey(caller, "RUSTUP_HOME"); n != 2 {
		t.Fatalf("test setup expected the caller slice to keep its two entries, got %d: %v", n, caller)
	}

	// No existing RUSTUP_HOME in the caller env: the override is appended.
	root3 := t.TempDir()
	s3 := newEnvSyncer(t, root3, Config{
		Env:        []string{"PATH=/bin", "HOME=/h"},
		RustupHome: "/configured/rustup",
	})
	if got3 := envMap(t, s3.cfg.Env); got3["RUSTUP_HOME"] != "/configured/rustup" {
		t.Fatalf("RUSTUP_HOME not appended when absent: %v", s3.cfg.Env)
	}
	if n := countKey(s3.cfg.Env, "RUSTUP_HOME"); n != 1 {
		t.Fatalf("appended override produced %d entries: %v", n, s3.cfg.Env)
	}
}

// A non-nil Env with no RustupHome override is still copied verbatim so the
// caller's slice cannot be aliased by the Syncer.
func TestNewEnvClonesCallerSlice(t *testing.T) {
	root := t.TempDir()
	caller := []string{"PATH=/bin", "HOME=/h", "CUSTOM_VAR=keep"}
	s := newEnvSyncer(t, root, Config{Env: caller})
	if len(s.cfg.Env) != len(caller) {
		t.Fatalf("syncer env length = %d, want %d", len(s.cfg.Env), len(caller))
	}
	for i := range caller {
		if s.cfg.Env[i] != caller[i] {
			t.Fatalf("syncer env[%d] = %q, want %q", i, s.cfg.Env[i], caller[i])
		}
	}
	caller[0] = "PATH=/mutated-after-New"
	if s.cfg.Env[0] != "PATH=/bin" {
		t.Fatalf("New aliased the caller Env slice: syncer sees %q", s.cfg.Env[0])
	}
}

// syncToolchain runs the configured install command with the constructed
// environment: a sh -c command records the RUSTUP_HOME, CARGO_HOME and
// TMPDIR it actually receives, including the RustupHome override.
func TestSyncToolchainPropagatesEnv(t *testing.T) {
	root := t.TempDir()
	rustupHome := filepath.Join(root, "rustup-home")
	cargoHome := filepath.Join(root, "cargo-home")
	tmpDir := filepath.Join(root, "tmp")
	for _, dir := range []string{rustupHome, cargoHome, tmpDir} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	// The inherited RUSTUP_HOME differs from the Config override so the
	// child's value proves which source won.
	t.Setenv("RUSTUP_HOME", filepath.Join(root, "inherited-rustup"))
	t.Setenv("CARGO_HOME", cargoHome)
	t.Setenv("TMPDIR", tmpDir)
	t.Setenv("PATH", "/usr/local/bin:/usr/bin:/bin")
	t.Setenv("HOME", root)
	t.Setenv("LANG", "C.UTF-8")

	// The script writes the environment it observes to env-seen.txt in
	// the command's working directory (the syncer root).
	script := `{ printf 'RUSTUP_HOME=%s\n' "$RUSTUP_HOME"; printf 'CARGO_HOME=%s\n' "$CARGO_HOME"; printf 'TMPDIR=%s\n' "$TMPDIR"; } > env-seen.txt`
	s := newEnvSyncer(t, root, Config{
		RustupHome:       rustupHome,
		ToolchainInstall: []string{"sh", "-c", script},
	})

	const channel = "1.82.0"
	if err := s.syncToolchain(context.Background(), channel); err != nil {
		t.Fatalf("syncToolchain: %v", err)
	}
	body, err := os.ReadFile(filepath.Join(root, "env-seen.txt"))
	if err != nil {
		t.Fatalf("the install command did not record its environment: %v", err)
	}
	seen := envMap(t, strings.Split(strings.TrimSpace(string(body)), "\n"))
	if seen["RUSTUP_HOME"] != rustupHome {
		t.Errorf("child RUSTUP_HOME = %q, want %q", seen["RUSTUP_HOME"], rustupHome)
	}
	if seen["CARGO_HOME"] != cargoHome {
		t.Errorf("child CARGO_HOME = %q, want %q", seen["CARGO_HOME"], cargoHome)
	}
	if seen["TMPDIR"] != tmpDir {
		t.Errorf("child TMPDIR = %q, want %q", seen["TMPDIR"], tmpDir)
	}
	if holds := s.Holds()["toolchain"]; holds != channel {
		t.Errorf("Holds()[toolchain] = %q, want %q", holds, channel)
	}
}
