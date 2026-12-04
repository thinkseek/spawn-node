//go:build linux

package executor

import (
	"bytes"
	"context"
	"errors"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/thinkseek/spawn-node/sandbox"
)

// requireUserNS skips unless user and mount namespaces work, as a normal
// user.
func requireUserNS(t *testing.T) {
	t.Helper()
	if os.Getuid() == 0 {
		t.Skip("run as a normal user")
	}
	ns := exec.Command("/bin/true")
	ns.SysProcAttr = &syscall.SysProcAttr{
		Cloneflags:  syscall.CLONE_NEWUSER | syscall.CLONE_NEWNS,
		UidMappings: []syscall.SysProcIDMap{{ContainerID: os.Getuid(), HostID: os.Getuid(), Size: 1}},
		GidMappings: []syscall.SysProcIDMap{{ContainerID: os.Getgid(), HostID: os.Getgid(), Size: 1}},
	}
	if err := ns.Run(); err != nil {
		t.Skipf("user namespaces unavailable: %v", err)
	}
	// A clone-only probe passes on hosts whose LSM still denies mount(2)
	// inside the namespace; the gate jobs need that mount, so probe it.
	// Skip only on the environmental denial; an unexpected probe error is
	// a real defect and fails the test.
	if err := sandbox.ProbeUnprivilegedMount(); err != nil {
		if errors.Is(err, sandbox.ErrUnprivilegedMountDenied) {
			t.Skipf("unprivileged mounts unavailable: %v", err)
		}
		t.Fatalf("sandbox mount probe failed unexpectedly: %v", err)
	}
}

// runGatePlan runs plan in the namespace helper; its outcome and output.
func runGatePlan(t *testing.T, plan *sandbox.Plan) (sandbox.Outcome, string) {
	t.Helper()
	exe, _ := os.Executable()
	var out bytes.Buffer
	p, err := sandbox.Namespace{Exe: exe}.Start(context.Background(), plan, &out, &out)
	if err != nil {
		t.Fatal(err)
	}
	select {
	case <-p.Done():
	case <-time.After(60 * time.Second):
		t.Fatal("helper hung")
	}
	return p.Outcome(), out.String()
}

// Review round 15 (P1-5): ~/.cargo/registry aliased to ~/.cargo is not
// kept; its credentials.toml stays hidden through the alias and at its
// place, while ~/.cargo/bin reads.
func TestGateCargoSubdirAliasedToCargoHomeHidesCredentials(t *testing.T) {
	requireUserNS(t)
	home := filepath.Join(resolved(t.TempDir()), "home")
	cargo := filepath.Join(home, ".cargo")
	if err := os.MkdirAll(filepath.Join(cargo, "bin"), 0o700); err != nil {
		t.Fatal(err)
	}
	os.WriteFile(filepath.Join(cargo, "bin", "cargo"), []byte("CARGO-BIN"), 0o700)
	os.WriteFile(filepath.Join(cargo, "credentials.toml"), []byte("LEAK-toml"), 0o600)
	os.WriteFile(filepath.Join(cargo, "credentials"), []byte("LEAK-plain"), 0o600)
	if err := os.Symlink(cargo, filepath.Join(cargo, "registry")); err != nil {
		t.Fatal(err)
	}
	slot := filepath.Join(resolved(t.TempDir()), "g12")
	os.MkdirAll(slot, 0o700)
	script := `cat "$C/registry/credentials.toml" "$C/credentials.toml" "$C/registry/credentials" "$C/credentials" 2>/dev/null; cat "$C/bin/cargo"; echo; echo RAN`
	plan := &sandbox.Plan{Slot: slot, TmpfsMB: 16, Argv: []string{"sh", "-c", script},
		Env: []string{"PATH=/usr/bin:/bin", "C=" + cargo}, Verdict: "v"}
	roots := shieldRoots(home, nil)
	// Review round 16 (P1-2): with ~/.cargo/bin and ~/.cargo in PATH too.
	path := filepath.Join(cargo, "bin") + ":" + cargo + ":/usr/bin:/bin"
	plan.SensitiveMasks = gateSensitiveMasks(home, nil, "", nil)
	plan.OptionalMasks = gateOptionalMasks(nil)
	plan.Keep = gateKeep(plan, home, "", cargo, "", path, "", roots)
	plan.Shields = gateShields(roots, plan.Slot)
	plan.Guarded = gateGuarded(home, cargo, roots)
	if slices.Contains(plan.Keep, filepath.Join(cargo, "registry")) || slices.Contains(plan.Keep, cargo) || !slices.Contains(plan.Keep, filepath.Join(cargo, "bin")) {
		t.Fatalf("keep %v", plan.Keep)
	}
	if !slices.ContainsFunc(plan.Shields, func(sh string) bool { return sandbox.WithinDir(sh, home) }) {
		t.Fatalf("home not shielded: %v", plan.Shields)
	}
	o, s := runGatePlan(t, plan)
	if !o.Started || strings.Contains(s, "LEAK") || !strings.Contains(s, "CARGO-BIN") || !strings.Contains(s, "RAN") {
		t.Fatalf("%+v %q", o, s)
	}
	// Kept anyway (a plan from elsewhere): the alias resolves to the
	// guarded ~/.cargo: the sandbox fails closed before mounting anything
	// (review round 17, P1-3).
	plan.Keep = append(plan.Keep, filepath.Join(cargo, "registry"))
	o, s = runGatePlan(t, plan)
	if o.Started || o.WrapperError != sandbox.ErrForbidden || strings.Contains(s, "LEAK") {
		t.Fatalf("registry kept: %+v %q", o, s)
	}
}

// gateFixture is a node home with ~/.netrc and ~/.cargo/credentials.toml
// (both secrets) and a slot, both in fresh temporary directories.
func gateFixture(t *testing.T) (home, cargo, slot string) {
	t.Helper()
	// ADR-012: root the fixture in a short /tmp directory rather than
	// TMPDIR. A test binds a herdr UNIX socket under home, and the
	// contract's >=90-byte TMPDIR would make a t.TempDir() home push that
	// socket past the 108-byte sun_path limit, failing net.Listen with
	// EINVAL. /tmp is itself a gate shield root, so the home stays hidden
	// inside the namespace exactly as it was under t.TempDir().
	root, err := os.MkdirTemp("/tmp", "sn-gate-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(root) })
	home = filepath.Join(root, "home")
	cargo = filepath.Join(home, ".cargo")
	slot = filepath.Join(root, "g14")
	for _, d := range []string{cargo, slot} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	os.WriteFile(filepath.Join(home, ".netrc"), []byte("LEAK-netrc"), 0o600)
	os.WriteFile(filepath.Join(cargo, "credentials.toml"), []byte("LEAK-cargo"), 0o600)
	return home, cargo, slot
}

// gatePlan is a gate plan as prepare makes it (keep, shields, optional
// masks) for script, with home, cargo, pgBin and PATH.
func gatePlan(home, cargo, pgBin, path, slot, script string, env ...string) *sandbox.Plan {
	plan := &sandbox.Plan{Slot: slot, TmpfsMB: 16, Argv: []string{"sh", "-c", script},
		Env: append([]string{"PATH=/usr/bin:/bin", "H=" + home, "C=" + cargo}, env...), Verdict: "v"}
	roots := shieldRoots(home, nil)
	plan.SensitiveMasks = gateSensitiveMasks(home, nil, "", nil)
	plan.OptionalMasks = gateOptionalMasks(nil)
	plan.Keep = gateKeep(plan, home, "", cargo, pgBin, path, "", roots)
	plan.Shields = gateShields(roots, plan.Slot)
	plan.Guarded = gateGuarded(home, cargo, roots)
	return plan
}

// Review round 16 (P1-2): ~/.cargo/bin aliased to the home and named in
// PATH is not kept: the home stays shielded, its secrets hidden.
func TestGatePathCargoBinAliasedToHomeKeepsHomeShielded(t *testing.T) {
	requireUserNS(t)
	home, cargo, slot := gateFixture(t)
	if err := os.Symlink(home, filepath.Join(cargo, "bin")); err != nil {
		t.Fatal(err)
	}
	script := `cat "$H/.netrc" "$C/bin/.netrc" "$C/credentials.toml" 2>/dev/null; echo RAN`
	plan := gatePlan(home, cargo, "", filepath.Join(cargo, "bin")+":/usr/bin:/bin", slot, script)
	if slices.Contains(plan.Keep, filepath.Join(cargo, "bin")) || slices.Contains(plan.Keep, home) ||
		!slices.ContainsFunc(plan.Shields, func(sh string) bool { return sandbox.WithinDir(sh, home) }) {
		t.Fatalf("keep %v shields %v", plan.Keep, plan.Shields)
	}
	o, s := runGatePlan(t, plan)
	if !o.Started || strings.Contains(s, "LEAK") || !strings.Contains(s, "RAN") {
		t.Fatalf("%+v %q", o, s)
	}
}

// Review round 16 (P2-3): ~/.cargo/registry on another volume (a link to
// an external cache) stays readable in the gate; ~/.cargo's credentials
// stay hidden.
func TestGateCargoRegistryOnExternalCacheReadable(t *testing.T) {
	requireUserNS(t)
	home, cargo, slot := gateFixture(t)
	cache := filepath.Join(resolved(t.TempDir()), "data01", "cargo-cache")
	os.MkdirAll(filepath.Join(cache, "index"), 0o700)
	os.WriteFile(filepath.Join(cache, "index", "crate"), []byte("CACHE-OK"), 0o600)
	if err := os.Symlink(cache, filepath.Join(cargo, "registry")); err != nil {
		t.Fatal(err)
	}
	script := `cat "$C/registry/index/crate"; echo; cat "$C/credentials.toml" "$H/.netrc" 2>/dev/null; echo RAN`
	plan := gatePlan(home, cargo, "", "/usr/bin:/bin", slot, script)
	if !slices.Contains(plan.Keep, filepath.Join(cargo, "registry")) || !slices.Contains(plan.Keep, cache) {
		t.Fatalf("keep %v", plan.Keep)
	}
	o, s := runGatePlan(t, plan)
	if !o.Started || strings.Contains(s, "LEAK") || !strings.Contains(s, "CACHE-OK") || !strings.Contains(s, "RAN") {
		t.Fatalf("%+v %q", o, s)
	}
}

// Review round 16 (P1-1): SPAWN_GATE_PG_BIN aliased to the shielded /tmp
// (/tmp-like root here: the home) is not kept: the shield stays, a socket
// made in it after the plan stays hidden.
func TestGatePGBinAliasedToShieldRootKeepsShield(t *testing.T) {
	requireUserNS(t)
	home, cargo, slot := gateFixture(t)
	pgx := filepath.Join(resolved(t.TempDir()), "pgx")
	os.MkdirAll(pgx, 0o700)
	if err := os.Symlink(home, filepath.Join(pgx, "bin")); err != nil {
		t.Fatal(err)
	}
	late := filepath.Join(home, "late-hc.sock")
	script := `cat "$H/.netrc" 2>/dev/null; test -e "$LATE" && echo LATE-VISIBLE; echo RAN`
	plan := gatePlan(home, cargo, filepath.Join(pgx, "bin"), "/usr/bin:/bin", slot, script, "LATE="+late)
	if slices.Contains(plan.Keep, filepath.Join(pgx, "bin")) || slices.Contains(plan.Keep, home) ||
		!slices.ContainsFunc(plan.Shields, func(sh string) bool { return sandbox.WithinDir(sh, home) }) {
		t.Fatalf("keep %v shields %v", plan.Keep, plan.Shields)
	}
	l, err := net.Listen("unix", late)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	o, s := runGatePlan(t, plan)
	if !o.Started || strings.Contains(s, "LEAK") || strings.Contains(s, "LATE-VISIBLE") || !strings.Contains(s, "RAN") {
		t.Fatalf("%+v %q", o, s)
	}
}

// Review round 15 (P1-4): SPAWN_GATE_PG_BIN=/tmp/bin keeps /tmp/bin,
// /tmp/lib and /tmp/share, never /tmp itself: /tmp stays shielded, a
// socket made in it after the plan stays hidden, the three stay readable.
func TestGatePGBinInTmpKeepsTmpShielded(t *testing.T) {
	requireUserNS(t)
	tag := strconv.Itoa(os.Getpid())
	for _, d := range []string{"/tmp/bin", "/tmp/lib", "/tmp/share"} {
		if _, err := os.Lstat(d); err == nil {
			t.Skipf("%s exists on this host: not touched", d)
		}
	}
	for _, d := range []string{"bin", "lib", "share"} {
		p := filepath.Join("/tmp", d)
		if err := os.Mkdir(p, 0o700); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { os.RemoveAll(p) })
		if err := os.WriteFile(filepath.Join(p, "pg-"+tag), []byte("PG-"+strings.ToUpper(d)), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	home := filepath.Join(resolved(t.TempDir()), "home")
	slot := filepath.Join(resolved(t.TempDir()), "g11")
	for _, d := range []string{home, slot} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	late := "/tmp/late-hc-" + tag + ".sock"
	script := `cat /tmp/bin/pg-$TAG /tmp/lib/pg-$TAG /tmp/share/pg-$TAG; echo; test -e "$LATE" && echo LATE-VISIBLE; echo RAN`
	plan := &sandbox.Plan{Slot: slot, TmpfsMB: 16, Argv: []string{"sh", "-c", script},
		Env: []string{"PATH=/usr/bin:/bin", "TAG=" + tag, "LATE=" + late}, Verdict: "v"}
	roots := shieldRoots(home, nil)
	plan.Keep = gateKeep(plan, home, "", "", "/tmp/bin", "", "", roots)
	plan.Shields = gateShields(roots, plan.Slot)
	for _, want := range []string{"/tmp/bin", "/tmp/lib", "/tmp/share"} {
		if !slices.Contains(plan.Keep, want) {
			t.Fatalf("keep lacks %s: %v", want, plan.Keep)
		}
	}
	if slices.Contains(plan.Keep, "/tmp") || !slices.Contains(plan.Shields, resolved("/tmp")) {
		t.Fatalf("/tmp kept or not shielded: keep %v shields %v", plan.Keep, plan.Shields)
	}
	l, err := net.Listen("unix", late) // after the plan
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close(); os.Remove(late) })
	o, s := runGatePlan(t, plan)
	if !o.Started || !strings.Contains(s, "PG-BINPG-LIBPG-SHARE") || strings.Contains(s, "LATE-VISIBLE") || !strings.Contains(s, "RAN") {
		t.Fatalf("%+v %q", o, s)
	}
}
