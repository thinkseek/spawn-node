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

// An explicit non-nil empty Env must survive New as non-nil and empty.
// os/exec treats a nil Cmd.Env as "inherit the whole process environment",
// so an empty slice gives the child an empty environment: a secret set only
// in the test process must not reach the child. The command uses an absolute
// /bin/sh path and a shell builtin, so it needs no PATH.
func TestNewEnvEmptySliceStaysEmpty(t *testing.T) {
	t.Setenv("SPAWN_SECRET_CANARY", "topsecret")
	root := t.TempDir()
	s := newEnvSyncer(t, root, Config{Env: []string{}})
	if s.cfg.Env == nil {
		t.Fatal("Env: []string{} became nil; os/exec would inherit os.Environ()")
	}
	if len(s.cfg.Env) != 0 {
		t.Fatalf("Env len = %d, want 0: %v", len(s.cfg.Env), s.cfg.Env)
	}
	const script = `printf "%s" "$SPAWN_SECRET_CANARY" > canary.txt`
	if err := s.runCmd(context.Background(), root, []string{"/bin/sh", "-c", script}); err != nil {
		t.Fatalf("runCmd: %v", err)
	}
	b, err := os.ReadFile(filepath.Join(root, "canary.txt"))
	if err != nil {
		t.Fatalf("read canary.txt: %v", err)
	}
	if len(b) != 0 {
		t.Fatalf("child inherited SPAWN_SECRET_CANARY=%q; want an empty value", string(b))
	}
}

// toolchainSyncConfig is a Config whose toolchain install succeeds without
// a real rustup and without relying on PATH; the channel is appended as $0.
func toolchainSyncConfig(rustupHome string) Config {
	return Config{
		RustupHome:       rustupHome,
		ToolchainInstall: []string{"/bin/sh", "-c", "exit 0"},
	}
}

// seedToolchainVersion creates toolchains/<ch>, lists it in .versions and,
// when rustupHome is non-empty, writes the rustup-home stamp. Passing an
// empty rustupHome simulates a legacy pre-upgrade hold with no stamp.
func seedToolchainVersion(t *testing.T, root, ch, rustupHome string) {
	t.Helper()
	dir := filepath.Join(root, "toolchains")
	chDir := filepath.Join(dir, ch)
	if err := os.MkdirAll(chDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if rustupHome != "" {
		if err := os.WriteFile(filepath.Join(chDir, toolchainRustupHomeFile),
			[]byte(rustupHome+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := cas.PushVersion(dir, ch); err != nil {
		t.Fatal(err)
	}
}

func readToolchainStamp(t *testing.T, root, ch string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(root, "toolchains", ch, toolchainRustupHomeFile))
	if err != nil {
		t.Fatalf("read stamp for %s: %v", ch, err)
	}
	return strings.TrimSpace(string(b))
}

// A legacy unstamped toolchains/<ch> is ignored by Holds/Has; Sync runs
// the install, writes the stamp bound to the active RUSTUP_HOME and then
// advertises the channel.
func TestToolchainLegacyUnstampedReSynced(t *testing.T) {
	root := t.TempDir()
	rh := filepath.Join(root, "rustup-home")
	s := newEnvSyncer(t, root, toolchainSyncConfig(rh))
	const ch = "1.82.0"
	seedToolchainVersion(t, root, ch, "")

	if got := s.Holds()["toolchain"]; got != "" {
		t.Fatalf("legacy unstamped hold advertised as %q", got)
	}
	if s.Has("toolchain", ch) {
		t.Fatal("Has(toolchain, ch) = true for a legacy unstamped hold")
	}
	changed, err := s.Sync(context.Background(), map[string]string{"toolchain": ch})
	if err != nil {
		t.Fatalf("Sync toolchain: %v", err)
	}
	if !changed {
		t.Fatal("Sync reported no change when re-syncing a legacy toolchain")
	}
	if got := s.Holds()["toolchain"]; got != ch {
		t.Fatalf("Holds()[toolchain] = %q, want %q", got, ch)
	}
	if !s.Has("toolchain", ch) {
		t.Fatal("Has(toolchain, ch) = false after the stamped re-sync")
	}
	if got := readToolchainStamp(t, root, ch); got != filepath.Clean(rh) {
		t.Fatalf("stamp = %q, want %q", got, filepath.Clean(rh))
	}
}

// A toolchains/<ch> stamped for a different rustup-home is ignored by
// Holds/Has; Sync reinstalls it and rewrites the stamp to the active home.
func TestToolchainMismatchedStampReSynced(t *testing.T) {
	root := t.TempDir()
	active := filepath.Join(root, "active-rustup")
	other := filepath.Join(root, "other-rustup")
	s := newEnvSyncer(t, root, toolchainSyncConfig(active))
	const ch = "1.82.0"
	seedToolchainVersion(t, root, ch, other)

	if got := s.Holds()["toolchain"]; got != "" {
		t.Fatalf("mismatched-stamp hold advertised as %q", got)
	}
	if s.Has("toolchain", ch) {
		t.Fatal("Has(toolchain, ch) = true for a toolchain stamped for another RUSTUP_HOME")
	}
	if _, err := s.Sync(context.Background(), map[string]string{"toolchain": ch}); err != nil {
		t.Fatalf("Sync toolchain: %v", err)
	}
	if got := s.Holds()["toolchain"]; got != ch {
		t.Fatalf("Holds()[toolchain] = %q, want %q", got, ch)
	}
	if got := readToolchainStamp(t, root, ch); got != filepath.Clean(active) {
		t.Fatalf("stamp after re-sync = %q, want active %q", got, filepath.Clean(active))
	}
}

// When the newest (current) version carries a mismatched stamp but the
// previous version matches the active RUSTUP_HOME, Holds skips current and
// returns the matching previous channel.
func TestToolchainCurrentMismatchFallsBackToPrevious(t *testing.T) {
	root := t.TempDir()
	active := filepath.Join(root, "rustup-home")
	s := newEnvSyncer(t, root, toolchainSyncConfig(active))
	// Seed the matching previous version first, then the mismatched current;
	// PushVersion keeps newest-first, so .versions orders current then prev.
	seedToolchainVersion(t, root, "1.70.0", active)
	seedToolchainVersion(t, root, "1.82.0", filepath.Join(root, "stale-rustup"))

	if got := s.Holds()["toolchain"]; got != "1.70.0" {
		t.Fatalf("Holds()[toolchain] = %q, want matching previous 1.70.0", got)
	}
	if !s.Has("toolchain", "1.70.0") {
		t.Fatal("Has(toolchain, 1.70.0) = false for the matching previous")
	}
	if s.Has("toolchain", "1.82.0") {
		t.Fatal("Has(toolchain, 1.82.0) = true for the mismatched current")
	}
}

// Trailing slashes and redundant "." segments in RustupHome normalize via
// filepath.Clean in the env entry, the effective home and the written stamp.
func TestRustupHomeTrailingSlashCleaned(t *testing.T) {
	root := t.TempDir()
	raw := filepath.Join(root, "rustup-home") + string(filepath.Separator) + "." + string(filepath.Separator)
	want := filepath.Clean(raw)
	s := newEnvSyncer(t, root, Config{
		RustupHome:       raw,
		ToolchainInstall: []string{"/bin/sh", "-c", "exit 0"},
	})
	if got := s.effectiveRustupHome(); got != want {
		t.Fatalf("effectiveRustupHome = %q, want cleaned %q", got, want)
	}
	wantEntry := "RUSTUP_HOME=" + want
	found := false
	for _, entry := range s.cfg.Env {
		if entry == wantEntry {
			found = true
		}
		if strings.HasPrefix(entry, "RUSTUP_HOME=") && entry != wantEntry {
			t.Fatalf("RUSTUP_HOME entry %q is not cleaned to %q", entry, wantEntry)
		}
	}
	if !found {
		t.Fatalf("cleaned entry %q absent from env %v", wantEntry, s.cfg.Env)
	}
	const ch = "1.82.0"
	if err := s.syncToolchain(context.Background(), ch); err != nil {
		t.Fatalf("syncToolchain: %v", err)
	}
	if got := readToolchainStamp(t, root, ch); got != want {
		t.Fatalf("stamp = %q, want cleaned path %q with no trailing slash", got, want)
	}
}

// TestSyncerDerivedPlatformHolds verifies that label-derived platform
// holds satisfy Has for os/arch requirements, are rejected on mismatch or
// empty values, and stay out of Holds() (the wire spec.holds).
func TestSyncerDerivedPlatformHolds(t *testing.T) {
	root := t.TempDir()
	derived := map[string]string{"os": "linux", "arch": "x86_64", "empty": ""}
	s := newEnvSyncer(t, root, Config{
		Static:  map[string]string{"pg": "16"},
		Derived: derived,
	})

	// New snapshots Derived into the Syncer's own guarded map, drops empty
	// values and detaches Config from the caller's map.
	if s.cfg.Derived != nil {
		t.Fatalf("New did not detach Config.Derived from the caller map: %v", s.cfg.Derived)
	}
	if v, ok := s.derived["empty"]; ok || v != "" {
		t.Fatalf("Derived snapshot kept an empty-value entry: %v", s.derived)
	}
	if s.derived["os"] != "linux" || s.derived["arch"] != "x86_64" || len(s.derived) != 2 {
		t.Fatalf("Derived snapshot = %v, want os=linux arch=x86_64", s.derived)
	}

	for _, tc := range []struct {
		key, value string
		want       bool
	}{
		{"os", "linux", true},
		{"arch", "x86_64", true},
		{"pg", "16", true}, // explicit Static holds keep working
		{"os", "macos", false},
		{"arch", "aarch64", false},
		{"os", "linux ", false}, // exact value match only
		{"os", "LINUX", false},
		{"os", "", false}, // an empty requirement value is never held
		{"arch", "", false},
		{"gpu", "x", false}, // a key with no derived/static hold
	} {
		if got := s.Has(tc.key, tc.value); got != tc.want {
			t.Errorf("Has(%q, %q) = %v, want %v", tc.key, tc.value, got, tc.want)
		}
	}

	// Derived keys must not be reported by Holds(): that map is what feeds
	// the registered wire spec.holds and the sync need computation.
	h := s.Holds()
	for _, key := range []string{"os", "arch"} {
		if v, ok := h[key]; ok {
			t.Errorf("Holds() leaked derived key %s=%q: %v", key, v, h)
		}
	}
	if h["pg"] != "16" {
		t.Errorf("Holds()[pg] = %q, want 16; full %v", h["pg"], h)
	}
}

// Explicit Static holds take precedence over Derived for the same key, while
// other derived keys still apply.
func TestSyncerExplicitStaticPrecedenceOverDerived(t *testing.T) {
	root := t.TempDir()
	s := newEnvSyncer(t, root, Config{
		Static:  map[string]string{"os": "macos"},
		Derived: map[string]string{"os": "linux", "arch": "x86_64"},
	})
	if !s.Has("os", "macos") {
		t.Error("explicit Static os=macos must satisfy Has(os, macos)")
	}
	if s.Has("os", "linux") {
		t.Error("Derived os=linux must not override explicit Static os=macos")
	}
	if !s.Has("arch", "x86_64") {
		t.Error("Derived arch=x86_64 still applies when os is explicitly held")
	}
	if h := s.Holds(); h["os"] != "macos" {
		t.Errorf("Holds()[os] = %q, want explicit macos; full %v", h["os"], h)
	}
}

// New snapshots the caller's Derived map: mutating, replacing or deleting
// entries in that map after construction cannot change the Syncer's answers.
func TestSyncerDerivedCloneImmuneToCallerMutation(t *testing.T) {
	root := t.TempDir()
	caller := map[string]string{"os": "linux", "arch": "x86_64"}
	s := newEnvSyncer(t, root, Config{Derived: caller})

	if !s.Has("os", "linux") || !s.Has("arch", "x86_64") {
		t.Fatalf("initial derived holds not satisfied: %v", s.derived)
	}

	caller["os"] = "macos"
	caller["arch"] = "aarch64"
	caller["new"] = "value"
	delete(caller, "arch")

	if !s.Has("os", "linux") {
		t.Error("caller mutation changed the cloned Derived os from linux")
	}
	if s.Has("os", "macos") {
		t.Error("caller mutation leaked os=macos into the Syncer")
	}
	if !s.Has("arch", "x86_64") {
		t.Error("caller delete of arch changed the cloned Derived")
	}
	if s.Has("arch", "aarch64") {
		t.Error("caller mutation leaked arch=aarch64 into the Syncer")
	}
	if s.Has("new", "value") {
		t.Error("caller-added key leaked into the cloned Derived")
	}
}

// A non-nil but empty caller Derived map is snapshotted as nil and never
// aliased: mutating that map after New has no effect. SetDerived then
// replaces the snapshot (its argument is cloned too) and can clear it back
// to nil/empty.
func TestSyncerDerivedEmptyMapAliasingAndSetDerived(t *testing.T) {
	root := t.TempDir()
	caller := map[string]string{} // non-nil empty, as a caller may pass
	s := newEnvSyncer(t, root, Config{Derived: caller})

	if s.derived != nil {
		t.Fatalf("empty Derived snapshot = %v, want nil", s.derived)
	}
	if s.cfg.Derived != nil {
		t.Fatalf("Config.Derived still references the caller map: %v", s.cfg.Derived)
	}
	caller["os"] = "linux" // post-New mutation of the originally empty map
	if s.Has("os", "linux") {
		t.Fatal("mutating the caller's empty Derived map after New affected Has")
	}

	// SetDerived installs a fresh snapshot the gate checks use.
	s.SetDerived(map[string]string{"os": "linux", "arch": "x86_64"})
	if !s.Has("os", "linux") || !s.Has("arch", "x86_64") {
		t.Fatalf("SetDerived did not install the holds: %v", s.derived)
	}

	// The map passed to SetDerived is cloned: later caller mutation is isolated.
	live := map[string]string{"os": "linux"}
	s.SetDerived(live)
	live["os"] = "macos"
	live["arch"] = "arm64"
	delete(live, "os")
	if !s.Has("os", "linux") {
		t.Error("post-SetDerived mutation changed the cloned os hold")
	}
	if s.Has("os", "macos") || s.Has("arch", "aarch64") {
		t.Error("post-SetDerived mutation leaked into Has")
	}

	// An all-empty argument clears the snapshot (cloneDerived returns nil).
	s.SetDerived(map[string]string{"os": "", "arch": ""})
	if s.derived != nil {
		t.Fatalf("all-empty SetDerived did not clear the snapshot: %v", s.derived)
	}
	if s.Has("os", "linux") || s.Has("arch", "x86_64") {
		t.Error("cleared Derived still satisfies platform holds")
	}

	// A nil argument also clears.
	s.SetDerived(nil)
	if s.derived != nil {
		t.Fatalf("SetDerived(nil) left snapshot %v", s.derived)
	}
}

// An explicit empty Static hold is present in Holds() and therefore wins by
// key presence: it suppresses the Derived value for the same key, while a key
// absent from Holds() still falls back to Derived. Both the derived value
// and an empty requirement value are rejected for the explicit-empty key.
func TestSyncerExplicitEmptyStaticSuppressesDerived(t *testing.T) {
	root := t.TempDir()
	s := newEnvSyncer(t, root, Config{
		Static:  map[string]string{"os": ""},
		Derived: map[string]string{"os": "linux", "arch": "x86_64"},
	})
	if v, ok := s.Holds()["os"]; !ok || v != "" {
		t.Fatalf("Holds()[os] = %q present=%v, want present empty", v, ok)
	}
	if s.Has("os", "linux") {
		t.Error("explicit empty Static os must suppress Derived os=linux")
	}
	if s.Has("os", "") {
		t.Error(`Has("os", "") must be false for an empty requirement value`)
	}
	if !s.Has("arch", "x86_64") {
		t.Error("Derived arch=x86_64 fallback must still apply when os is explicitly empty")
	}
}
