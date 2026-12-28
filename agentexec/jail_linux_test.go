//go:build linux

package agentexec

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/thinkseek/spawn-node/sandbox"
	"github.com/thinkseek/spawn-node/tiers"
)

func init() {
	// Route the sandbox mount probe through the agentexec test binary's
	// re-exec helper registry (TestMain in runtime2_test.go). Only tests
	// whose helper itself performs a Go-side syscall.Mount use this; the
	// bwrap-only jails probe mount capability through bwrap in bwrapOrSkip.
	testHelpers[sandbox.MountProbeHelper] = func([]string) int {
		return sandbox.RunMountProbe()
	}
}

// bwrapOrSkip is bwrap's path, or a skip when it (or unprivileged user
// namespaces) is unavailable, unless SPAWN_REQUIRE_BWRAP=1 (N199, N252).
func bwrapOrSkip(t *testing.T) string {
	t.Helper()
	fail := t.Skipf
	if os.Getenv("SPAWN_REQUIRE_BWRAP") == "1" {
		fail = t.Fatalf
	}
	p, err := exec.LookPath("bwrap")
	if err != nil {
		fail("no bwrap: %v", err)
		return ""
	}
	if out, err := exec.Command(p, "--ro-bind", "/", "/", "--unshare-pid", "--", "/bin/true").CombinedOutput(); err != nil {
		fail("bwrap cannot make namespaces here: %v: %s", err, out)
		return ""
	}
	// The jail delegates its mounts to bwrap itself (see Argv in jail.go:
	// --ro-bind/--tmpfs with --unshare-pid/--unshare-ipc), so mount
	// capability must be probed through the selected bwrap binary rather
	// than through the Go sandbox helper. A setuid bwrap or an AppArmor
	// profile may grant bwrap mounts while Go-side mount(2) stays denied;
	// probing the wrong mechanism would skip (or, under
	// SPAWN_REQUIRE_BWRAP=1, fail) runnable jails.
	if out, err := exec.Command(p,
		"--ro-bind", "/", "/",
		"--unshare-pid", "--unshare-ipc",
		"--size", "65536", "--tmpfs", "/tmp",
		"--", "/bin/true").CombinedOutput(); err != nil {
		fail("bwrap cannot mount tmpfs here: %v: %s", err, out)
		return ""
	}
	return p
}

// The real jail on a Linux node (§5 "PR-1: real bwrap jail"): from inside,
// node.key reads empty, / is read-only (EROFS on a host-writable path),
// /dev/shm and /tmp are empty, the spawn-hc socket is unreachable, the L0
// tmpfs takes a small write and then ENOSPC past --size, a host PID
// cannot be signalled, the IPC namespace is not the host's, another engine's home is hidden, the job's out
// directory is writable. Mutation: without the state mask node.key is
// readable, and the check says so.
func TestRealJailIsolation(t *testing.T) {
	bwrap := bwrapOrSkip(t)
	base := os.Getenv("SPAWN_JAIL_TEST_ROOT") // outside /tmp, which the jail masks
	if base == "" {
		home, _ := os.UserHomeDir()
		base = home
	}
	root, err := os.MkdirTemp(base, "spawn-jail-test-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(root) })
	mk := func(rel string) string {
		p := filepath.Join(root, rel)
		if err := os.MkdirAll(p, 0o700); err != nil {
			t.Fatal(err)
		}
		return p
	}
	state := mk("state")
	key := filepath.Join(state, "node.key")
	if err := os.WriteFile(key, []byte("SECRET-KEY"), 0o600); err != nil {
		t.Fatal(err)
	}
	homes := mk("homes")
	home := mk("homes/claude")
	other := mk("homes/codex")
	_ = os.WriteFile(filepath.Join(other, "auth.json"), []byte("x"), 0o600)
	dir := mk("l1/spawn-node/agent/job-0000000001.1")
	mk("l1/spawn-node/agent/job-0000000001.1/l0")
	out := mk("l1/spawn-node/agent/job-0000000001.1/out")
	// A mirror with one commit.
	src := mk("src")
	for _, a := range [][]string{{"init", "-q"}, {"-c", "user.name=t", "-c", "user.email=t@t", "commit", "-q", "--allow-empty", "-m", "b"}} {
		if o, err := exec.Command("git", append([]string{"-C", src}, a...)...).CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v %s", a, err, o)
		}
	}
	mirror := filepath.Join(root, "repos", "spawn.git")
	if err := os.MkdirAll(filepath.Dir(mirror), 0o700); err != nil {
		t.Fatal(err)
	}
	if o, err := exec.Command("git", "clone", "-q", "--bare", src, mirror).CombinedOutput(); err != nil {
		t.Fatalf("%v %s", err, o)
	}
	b, _ := exec.Command("git", "-C", mirror, "rev-parse", "HEAD").Output()
	baseCommit := strings.TrimSpace(string(b))
	empty := filepath.Join(state, "jail-empty")
	if err := EnsureEmptyFile(empty); err != nil {
		t.Fatal(err)
	}
	emptyDir := filepath.Join(state, "jail-empty.d")
	if err := EnsureEmptyDir(emptyDir); err != nil {
		t.Fatal(err)
	}
	// The test binary stands in for spawn-node (TestMain runs agent-wrap);
	// copied out of the build dir, which may sit under the masked /tmp.
	exe, _ := os.Executable()
	bin, err := os.ReadFile(exe)
	if err != nil {
		t.Fatal(err)
	}
	self := filepath.Join(mk("bin"), "spawn-node")
	if err := os.WriteFile(self, bin, 0o700); err != nil {
		t.Fatal(err)
	}
	hostPID := os.Getpid()
	hostIPC, err := os.Readlink("/proc/self/ns/ipc")
	if err != nil {
		t.Fatal(err)
	}
	// A live spawn-hc socket in a herdr-core directory: masked, the
	// engine cannot reach it (an unjailed pane).
	sockDir := mk("run/herdr-core")
	sock := filepath.Join(sockDir, "herdr.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	// The root-write probe targets a directory the user may write on the
	// host (the test root, not a jail bind): only the read-only "/" stops
	// it, and the error must be EROFS, not a permission error.
	check := `r=$1; key=$2; other=$3; hostpid=$4; hostrw=$5; sock=$6; hostipc=$7
[ -n "${SPAWN_HC_LEAK:-}" ] && echo hc-env-leaked >>"$r"
[ "${SPAWN_LAUNCH_ENV:-}" = "kept" ] || echo launch-env-missing >>"$r"
[ "$(readlink /proc/self/ns/ipc)" = "$hostipc" ] && echo host-ipc-shared >>"$r"
[ -s "$key" ] && echo key-readable >>"$r"
if err=$( { : >"$hostrw/root-write"; } 2>&1 ); then echo root-writable >>"$r"
else case $err in *"Read-only file system"*) ;; *) echo "root-write-not-erofs: $err" >>"$r";; esac; fi
[ -n "$(ls -A /dev/shm 2>/dev/null)" ] && echo shm-visible >>"$r"
[ -n "$(ls -A /tmp 2>/dev/null)" ] && echo tmp-visible >>"$r"
[ -e "$other/auth.json" ] && echo other-home-visible >>"$r"
[ -e "$sock" ] && echo herdr-socket-visible >>"$r"
( : >/dev/spawn-jail-test ) 2>/dev/null && echo dev-writable >>"$r"
( : >/dev/shm/spawn-jail-test ) 2>/dev/null && echo shm-writable >>"$r"
( : >/tmp/spawn-jail-test ) 2>/dev/null && echo tmp-writable >>"$r"
# M2: the only writable tmpfs is the job's own sized L0 scratch.
scratch=$(dirname "$TMPDIR")
grep ' - tmpfs ' /proc/self/mountinfo | awk '{print $5, $6}' | while read -r mp opts; do
  [ -d "$mp" ] || continue # a device node bound from the host /dev holds no storage
  case "$opts" in rw*) [ "$mp" = "$scratch" ] || echo "writable-tmpfs $mp" >>"$r";; esac
done
kill -0 "$hostpid" 2>/dev/null && echo host-pid-signalable >>"$r"
dd if=/dev/zero of="$TMPDIR/small" bs=1048576 count=1 2>/dev/null || echo l0-unwritable >>"$r"
rm -f "$TMPDIR/small"
dd if=/dev/zero of="$TMPDIR/fill" bs=1048576 count=8 2>/dev/null && echo over-size-written >>"$r"
rm -f "$TMPDIR/fill" # the hand-back commits in this same tmpfs
echo done >>"$r"
`
	script := filepath.Join(root, "check.sh")
	if err := os.WriteFile(script, []byte(check), 0o700); err != nil {
		t.Fatal(err)
	}
	launchEnv := map[string]string{"PATH": "/usr/local/bin:/usr/bin:/bin", "HOME": home, "GIT_AUTHOR_NAME": "a", "GIT_AUTHOR_EMAIL": "a@a",
		"GIT_COMMITTER_NAME": "a", "GIT_COMMITTER_EMAIL": "a@a", "GIT_CONFIG_NOSYSTEM": "1", "SPAWN_LAUNCH_ENV": "kept"}
	var lastOut string // the jail's output, for a failure
	run := func(masks []string) string {
		res := filepath.Join(out, "res")
		_ = os.Remove(res)
		_ = os.RemoveAll(filepath.Join(out, HandoffFile))
		j := Jail{Bwrap: bwrap, Empty: empty, EmptyDir: emptyDir, Masks: append(masks, "/tmp", "/dev/shm", homes)}
		argv, err := j.Argv(Launch{Ask: tiers.Ask{Tier: tiers.L0, MB: 4}, Dir: dir, Home: home, Self: self, Mirror: mirror, Base: baseCommit,
			Engine: []string{"/bin/sh", script, res, key, other, strconv.Itoa(hostPID), root, sock, hostIPC}, Visible: []string{script},
			Masks: HerdrMaskDirs(sock, nil), Env: launchEnv})
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, argv[0], argv[1:]...)
		// Review round 13 (P1-6): bwrap runs with spawn-hc's environment
		// (here SPAWN_HC_LEAK); only the launch's reaches the engine.
		cmd.Env = []string{"PATH=/usr/local/bin:/usr/bin:/bin", "SPAWN_HC_LEAK=1"}
		o, err := cmd.CombinedOutput()
		lastOut = string(o)
		r, _ := os.ReadFile(res)
		if !strings.Contains(string(r), "done") {
			t.Fatalf("the check did not run: %v\n%s\n%s", err, o, r)
		}
		return string(r)
	}
	if got := run([]string{state}); got != "done\n" {
		t.Fatalf("jail leaks:\n%s", got)
	}
	if _, err := os.Stat(filepath.Join(out, HandoffFile)); err != nil {
		t.Fatalf("no handoff from inside the jail: %v\n%s", err, lastOut)
	}
	if _, err := os.Stat(filepath.Join(root, "root-write")); !os.IsNotExist(err) {
		t.Fatalf("the jail wrote the host: %v", err)
	}
	if got := run(nil); !strings.Contains(got, "key-readable") {
		t.Fatalf("mutation: without the state mask node.key stayed hidden: %s", got)
	}
}

// The startup probe (§4.8, H2): with the node's masks the smoke jail
// hides node.key, gets EROFS on a host-writable path and cannot reach the
// spawn-hc socket; without the herdr mask the socket is reachable and the
// probe fails (no jail is offered).
func TestJailProbeRun(t *testing.T) {
	bwrap := bwrapOrSkip(t)
	base := os.Getenv("SPAWN_JAIL_TEST_ROOT")
	if base == "" {
		base, _ = os.UserHomeDir()
	}
	root, err := os.MkdirTemp(base, "spawn-jail-probe-test-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(root) })
	state := filepath.Join(root, "state")
	sockDir := filepath.Join(root, "run", "herdr-core")
	for _, d := range []string{state, sockDir} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	key := filepath.Join(state, "node.key")
	if err := os.WriteFile(key, []byte("SECRET"), 0o600); err != nil {
		t.Fatal(err)
	}
	empty := filepath.Join(state, "jail-empty")
	if err := EnsureEmptyFile(empty); err != nil {
		t.Fatal(err)
	}
	emptyDir := filepath.Join(state, "jail-empty.d")
	if err := EnsureEmptyDir(emptyDir); err != nil {
		t.Fatal(err)
	}
	sock := filepath.Join(sockDir, "herdr.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	p := JailProbe{Bwrap: bwrap, Empty: empty, EmptyDir: emptyDir, Masks: HerdrMaskDirs(sock, nil), NodeKey: key, Unreachable: []string{sock}, Scratch: root}
	v, err := p.Run(context.Background())
	if err != nil || !strings.HasPrefix(v, "bwrap ") {
		t.Fatalf("probe: %q %v", v, err)
	}
	// H2/H3: the probe runs each engine home bound read-write under its
	// masked parent, as a launch does.
	homes := filepath.Join(root, "homes")
	for _, h := range []string{"claude", "codex"} {
		if err := os.MkdirAll(filepath.Join(homes, h), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	p.Masks = append(p.Masks, homes)
	p.Homes = []string{filepath.Join(homes, "claude"), filepath.Join(homes, "codex")}
	if v, err = p.Run(context.Background()); err != nil {
		t.Fatalf("probe with engine homes: %q %v", v, err)
	}
	for _, h := range p.Homes {
		if ents, _ := os.ReadDir(h); len(ents) != 0 {
			t.Fatalf("the probe left %v in %s", ents, h)
		}
	}
	bad := p
	bad.Homes = []string{filepath.Join(homes, "missing")}
	if _, err := bad.Run(context.Background()); err == nil {
		t.Fatal("a probe over a missing engine home passed")
	}
	p.Homes = nil
	p.Masks = nil
	if _, err := p.Run(context.Background()); err == nil || !strings.Contains(err.Error(), "reachable") {
		t.Fatalf("mutation: an unmasked spawn-hc socket passed the probe: %v", err)
	}
}

// Review round 17 (P1-4): in the real jail, an engine home swapped for
// another directory after the node's last check (bwrap binds the new
// one) is caught by agent-wrap inside, before the workspace or the
// engine: exit WrapFailedExit, no handoff, the engine never ran.
func TestRealJailRefusesSwappedEngineHome(t *testing.T) {
	bwrap := bwrapOrSkip(t)
	base := os.Getenv("SPAWN_JAIL_TEST_ROOT")
	if base == "" {
		base, _ = os.UserHomeDir()
	}
	root, err := os.MkdirTemp(base, "spawn-jail-pin-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(root) })
	root, _ = filepath.EvalSymlinks(root)
	mk := func(rel string) string {
		p := filepath.Join(root, rel)
		if err := os.MkdirAll(p, 0o700); err != nil {
			t.Fatal(err)
		}
		return p
	}
	state := mk("state")
	home := mk("homes/claude")
	dir := mk("l1/spawn-node/agent/job-0000000002.1")
	mk("l1/spawn-node/agent/job-0000000002.1/l1/tmp")
	out := mk("l1/spawn-node/agent/job-0000000002.1/out")
	src := mk("src")
	for _, a := range [][]string{{"init", "-q"}, {"-c", "user.name=t", "-c", "user.email=t@t", "commit", "-q", "--allow-empty", "-m", "b"}} {
		if o, err := exec.Command("git", append([]string{"-C", src}, a...)...).CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v %s", a, err, o)
		}
	}
	mirror := filepath.Join(mk("repos"), "spawn.git")
	if o, err := exec.Command("git", "clone", "-q", "--bare", src, mirror).CombinedOutput(); err != nil {
		t.Fatalf("%v %s", err, o)
	}
	b, _ := exec.Command("git", "-C", mirror, "rev-parse", "HEAD").Output()
	empty, emptyDir := filepath.Join(state, "jail-empty"), filepath.Join(state, "jail-empty.d")
	if err := EnsureEmptyFile(empty); err != nil {
		t.Fatal(err)
	}
	if err := EnsureEmptyDir(emptyDir); err != nil {
		t.Fatal(err)
	}
	exe, _ := os.Executable()
	bin, _ := os.ReadFile(exe)
	self := filepath.Join(mk("bin"), "spawn-node")
	if err := os.WriteFile(self, bin, 0o700); err != nil {
		t.Fatal(err)
	}
	pin, err := PinHome(home)
	if err != nil {
		t.Fatal(err)
	}
	defer pin.Close()
	marker := filepath.Join(out, "engine-ran")
	launch := func() (int, string) {
		j := Jail{Bwrap: bwrap, Empty: empty, EmptyDir: emptyDir, Masks: []string{"/tmp", "/dev/shm", filepath.Join(root, "homes")}}
		argv, err := j.Argv(Launch{Ask: tiers.Ask{Tier: tiers.L1}, Dir: dir, Home: home, HomeDev: pin.Dev, HomeIno: pin.Ino, Self: self,
			Mirror: mirror, Base: strings.TrimSpace(string(b)), Engine: []string{"/bin/sh", "-c", "touch " + marker},
			Env: map[string]string{"PATH": "/usr/local/bin:/usr/bin:/bin", "HOME": home, "GIT_CONFIG_NOSYSTEM": "1",
				"GIT_AUTHOR_NAME": "a", "GIT_AUTHOR_EMAIL": "a@a", "GIT_COMMITTER_NAME": "a", "GIT_COMMITTER_EMAIL": "a@a"}})
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, argv[0], argv[1:]...)
		cmd.Env = []string{"PATH=/usr/local/bin:/usr/bin:/bin"}
		o, _ := cmd.CombinedOutput()
		return cmd.ProcessState.ExitCode(), string(o)
	}
	if code, o := launch(); code != 0 {
		t.Fatalf("the staged home: exit %d %s", code, o)
	}
	if _, err := os.Stat(marker); err != nil {
		t.Fatalf("the engine did not run with the staged home: %v", err)
	}
	os.Remove(marker)
	os.Remove(filepath.Join(out, HandoffFile))
	os.RemoveAll(filepath.Join(dir, "l1", "ws"))
	if err := os.Rename(home, home+"-old"); err != nil {
		t.Fatal(err)
	}
	mk("homes/claude") // another directory in its place
	code, o := launch()
	if code != WrapFailedExit || !strings.Contains(o, "engine home moved") {
		t.Fatalf("swapped home: exit %d %s", code, o)
	}
	if _, err := os.Stat(marker); !os.IsNotExist(err) {
		t.Fatal("the engine ran with a swapped home")
	}
	if _, err := os.Stat(filepath.Join(out, HandoffFile)); !os.IsNotExist(err) {
		t.Fatal("a handoff from a swapped home")
	}
}

func init() { testHelpers["jail-alias-run"] = jailAliasRun }

// jailAliasRun (in a user and mount namespace of its own: TestJailRefuses
// MaskAliases) builds a jail masking <root>/state and <root>/homes (the
// engine home <root>/homes/claude bound back), checks Argv passes, then
// binds a masked directory where the jail would show it, case by case,
// and prints whether Argv and JailProbe.Run refuse each.
func jailAliasRun(args []string) int {
	bwrap, root := args[0], args[1]
	if err := syscall.Mount("", "/", "", syscall.MS_REC|syscall.MS_PRIVATE, ""); err != nil {
		fmt.Println("MOUNT-FAILED", err)
		return 2
	}
	state, homes := filepath.Join(root, "state"), filepath.Join(root, "homes")
	home, job := filepath.Join(homes, "claude"), filepath.Join(root, "job")
	j := Jail{Bwrap: bwrap, Empty: filepath.Join(root, "empty"), EmptyDir: filepath.Join(root, "empty.d"), Masks: []string{state, homes}}
	l := Launch{Ask: tiers.Ask{Tier: tiers.L0, MB: 1}, Dir: job, Home: home, Self: "/bin/sh", Mirror: job,
		Env: map[string]string{"PATH": "/usr/bin:/bin", "HOME": home}}
	if _, err := j.Argv(l); err != nil {
		fmt.Println("PRE-FAIL", err)
		return 2
	}
	fmt.Println("PRE-OK")
	probe := JailProbe{Bwrap: bwrap, Empty: j.Empty, EmptyDir: j.EmptyDir, Masks: j.Masks,
		NodeKey: filepath.Join(state, "node.key"), Homes: []string{home}, Scratch: root}
	for _, c := range []struct{ name, src, dst string }{
		{"state-at-pub", state, filepath.Join(root, "pub")},
		{"homes-at-pub", homes, filepath.Join(root, "pub")},
		{"state-in-home", state, filepath.Join(home, "sub")},
	} {
		if err := syscall.Mount(c.src, c.dst, "", syscall.MS_BIND, ""); err != nil {
			fmt.Println("MOUNT-FAILED", c.name, err)
			return 2
		}
		_, aerr := j.Argv(l)
		_, perr := probe.Run(context.Background())
		for _, r := range []struct {
			what string
			err  error
		}{{"ARGV", aerr}, {"PROBE", perr}} {
			if r.err != nil && strings.Contains(r.err.Error(), "shows the mask") {
				fmt.Println(r.what+"-REFUSED", c.name)
			} else {
				fmt.Println(r.what+"-PASSED", c.name, r.err)
			}
		}
		if err := syscall.Unmount(c.dst, 0); err != nil {
			fmt.Println("UNMOUNT-FAILED", c.name, err)
			return 2
		}
	}
	return 0
}

// Review round 25 (P1-3): a mount that shows a masked directory (the
// node's state, the engine homes' parent) at a path the jail shows,
// outside every mask or in the engine's writable home, makes both Argv
// and JailProbe.Run fail closed; without one, Argv passes.
func TestJailRefusesMaskAliases(t *testing.T) {
	bwrap := bwrapOrSkip(t)
	// This test's jail-alias-run helper performs a Go-side syscall.Mount
	// inside its own user+mount namespace (not a bwrap mount), so it needs
	// the Go-side mount capability in addition to a runnable bwrap. Skip
	// only on the environmental denial; an unexpected probe error fails.
	if err := sandbox.ProbeUnprivilegedMount(); err != nil {
		if errors.Is(err, sandbox.ErrUnprivilegedMountDenied) {
			t.Skipf("Go-side mounts unavailable here: %v", err)
		}
		t.Fatalf("sandbox mount probe failed unexpectedly: %v", err)
	}
	root := t.TempDir()
	for _, d := range []string{"state", "homes/claude/sub", "homes/codex", "job/l0", "job/out", "pub"} {
		if err := os.MkdirAll(filepath.Join(root, d), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	for f, b := range map[string]string{"state/node.key": "SECRET", "homes/codex/auth.json": "TOKEN"} {
		if err := os.WriteFile(filepath.Join(root, f), []byte(b), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := EnsureEmptyFile(filepath.Join(root, "empty")); err != nil {
		t.Fatal(err)
	}
	if err := EnsureEmptyDir(filepath.Join(root, "empty.d")); err != nil {
		t.Fatal(err)
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(exe, "jail-alias-run", bwrap, root)
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Cloneflags:  syscall.CLONE_NEWUSER | syscall.CLONE_NEWNS,
		UidMappings: []syscall.SysProcIDMap{{ContainerID: 0, HostID: os.Getuid(), Size: 1}},
		GidMappings: []syscall.SysProcIDMap{{ContainerID: 0, HostID: os.Getgid(), Size: 1}},
	}
	out, err := cmd.CombinedOutput()
	if err != nil && len(out) == 0 {
		t.Skipf("user and mount namespaces unavailable here: %v", err)
	}
	s := string(out)
	t.Logf("helper:\n%s", s)
	if err != nil || !strings.Contains(s, "PRE-OK") {
		t.Fatalf("helper: %v", err)
	}
	for _, c := range []string{"state-at-pub", "homes-at-pub", "state-in-home"} {
		for _, w := range []string{"ARGV", "PROBE"} {
			if !strings.Contains(s, w+"-REFUSED "+c+"\n") {
				t.Errorf("%s did not refuse %s", w, c)
			}
		}
	}
}

// Review rounds 26 (P2-1), 27 and 28 (P2-3): in the real jail (bwrap
// --unshare-pid --proc /proc), an engine that leaves a detached process
// behind and exits at once does not keep it alive into the hand-back:
// agent-wrap (pid 2 there) kills and waits for it first. Checked without
// timing: agent-wrap's git is a wrapper that, at the first git once the
// engine recorded its leftover's pid (the hand-back's first git), records
// whether that process is still alive (and fails the hand-back if so).
func TestJailQuiescesLeftoverEngineChild(t *testing.T) {
	bwrap := bwrapOrSkip(t)
	realGit, err := exec.LookPath("git")
	if err != nil {
		t.Skip("no git")
	}
	base := os.Getenv("SPAWN_JAIL_TEST_ROOT") // outside /tmp, which the jail masks
	if base == "" {
		base, _ = os.UserHomeDir()
	}
	root, err := os.MkdirTemp(base, "spawn-jail-quiesce-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(root) })
	mk := func(rel string) string {
		p := filepath.Join(root, rel)
		if err := os.MkdirAll(p, 0o700); err != nil {
			t.Fatal(err)
		}
		return p
	}
	state, homes := mk("state"), mk("homes")
	home := mk("homes/claude")
	dir := mk("l1/spawn-node/agent/job-0000000002.1")
	mk("l1/spawn-node/agent/job-0000000002.1/l0")
	out := mk("l1/spawn-node/agent/job-0000000002.1/out")
	src := mk("src")
	for _, a := range [][]string{{"init", "-q"}, {"-c", "user.name=t", "-c", "user.email=t@t", "commit", "-q", "--allow-empty", "-m", "b"}} {
		if o, err := exec.Command("git", append([]string{"-C", src}, a...)...).CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v %s", a, err, o)
		}
	}
	mirror := filepath.Join(mk("repos"), "spawn.git")
	if o, err := exec.Command("git", "clone", "-q", "--bare", src, mirror).CombinedOutput(); err != nil {
		t.Fatalf("%v %s", err, o)
	}
	b, _ := exec.Command("git", "-C", mirror, "rev-parse", "HEAD").Output()
	baseCommit := strings.TrimSpace(string(b))
	empty, emptyDir := filepath.Join(state, "jail-empty"), filepath.Join(state, "jail-empty.d")
	if err := EnsureEmptyFile(empty); err != nil {
		t.Fatal(err)
	}
	if err := EnsureEmptyDir(emptyDir); err != nil {
		t.Fatal(err)
	}
	exe, _ := os.Executable()
	bin, err := os.ReadFile(exe)
	if err != nil {
		t.Fatal(err)
	}
	binDir := mk("bin")
	self := filepath.Join(binDir, "spawn-node")
	if err := os.WriteFile(self, bin, 0o700); err != nil {
		t.Fatal(err)
	}
	// The probe: before the engine recorded its leftover, plain git (the
	// clone and checkout); at the first git after, the leftover's state.
	probe := filepath.Join(out, "quiesce-probe")
	gitWrap := filepath.Join(binDir, "git-probe")
	script := `#!/bin/sh
out='` + out + `'
if [ -f "$out/child.pid" ] && [ ! -e "$out/quiesce-probe" ]; then
  pid=$(cat "$out/child.pid")
  if [ -r "/proc/$pid/stat" ] && [ "$(sed 's/^.*) //' "/proc/$pid/stat" | cut -d' ' -f1)" != Z ]; then
    echo ALIVE_AT_HANDBACK >"$out/quiesce-probe"
    exit 99
  fi
  echo DEAD_BEFORE_HANDBACK >"$out/quiesce-probe"
fi
exec '` + realGit + `' "$@"
`
	if err := os.WriteFile(gitWrap, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	engine := `o=$1
nohup sleep 60 </dev/null >/dev/null 2>&1 &
echo $! >"$o/child.pid.part" && mv "$o/child.pid.part" "$o/child.pid"
while [ ! -e "/proc/$(cat "$o/child.pid")" ]; do sleep 0.01; done
exit 0
`
	j := Jail{Bwrap: bwrap, Empty: empty, EmptyDir: emptyDir, Masks: []string{state, "/tmp", "/dev/shm", homes}}
	argv, err := j.Argv(Launch{Ask: tiers.Ask{Tier: tiers.L0, MB: 4}, Dir: dir, Home: home, Self: self, Mirror: mirror, Base: baseCommit,
		Git: gitWrap, Engine: []string{"/bin/sh", "-c", engine, "sh", out}, Visible: []string{gitWrap, realGit},
		Env: map[string]string{"PATH": "/usr/local/bin:/usr/bin:/bin", "HOME": home, "GIT_AUTHOR_NAME": "a", "GIT_AUTHOR_EMAIL": "a@a",
			"GIT_COMMITTER_NAME": "a", "GIT_COMMITTER_EMAIL": "a@a"}})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, argv[0], argv[1:]...)
	cmd.Env = []string{"PATH=/usr/local/bin:/usr/bin:/bin"}
	o, err := cmd.CombinedOutput()
	got, _ := os.ReadFile(probe)
	if strings.TrimSpace(string(got)) != "DEAD_BEFORE_HANDBACK" {
		t.Fatalf("the leftover at the hand-back's first git: %q (%v)\n%s", got, err, o)
	}
	if err != nil {
		t.Fatalf("jailed agent-wrap: %v\n%s", err, o)
	}
	b, err = os.ReadFile(filepath.Join(out, HandoffFile))
	if err != nil {
		t.Fatalf("no hand-back: %v\n%s", err, o)
	}
	var h Handoff
	if err := json.Unmarshal(b, &h); err != nil || h.Head != baseCommit {
		t.Fatalf("handed back %s %v (base %s)", b, err, baseCommit)
	}
}

// Review round 31 (P1-2): in the real jail, a former L1 root's job
// directories are hidden (its spawn-node directory masked), and so is a
// former root with no spawn-node directory (masked whole: what another
// disk mounted there holds is never shown), nothing made on either.
func TestRealJailMasksFormerRoots(t *testing.T) {
	bwrap := bwrapOrSkip(t)
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range []string{"job/l0", "job/out", "home", "mirror", "a/spawn-node/agent/agent-0ld0000001.2", "b"} {
		if err := os.MkdirAll(filepath.Join(root, d), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	secret := filepath.Join(root, "a/spawn-node/agent/agent-0ld0000001.2/secret")
	other := filepath.Join(root, "b/other-disk")
	for _, f := range []string{secret, other} {
		if err := os.WriteFile(f, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	empty, emptyDir := filepath.Join(root, "empty"), filepath.Join(root, "empty.d")
	if err := EnsureEmptyFile(empty); err != nil {
		t.Fatal(err)
	}
	if err := EnsureEmptyDir(emptyDir); err != nil {
		t.Fatal(err)
	}
	j := Jail{Bwrap: bwrap, Empty: empty, EmptyDir: emptyDir, FormerRoots: []string{filepath.Join(root, "a"), filepath.Join(root, "b")}}
	l := Launch{Ask: tiers.Ask{Tier: tiers.L0, MB: 1}, Dir: filepath.Join(root, "job"), Home: filepath.Join(root, "home"), Self: "/bin/sh",
		Mirror: filepath.Join(root, "mirror"), Env: map[string]string{"PATH": "/usr/bin:/bin"}}
	argv, err := j.mounts(l)
	if err != nil {
		t.Fatal(err)
	}
	script := `[ -e "$1" ] && echo A-VISIBLE; [ -e "$2" ] && echo B-VISIBLE; [ -d "$3" ] || echo B-GONE; echo done`
	argv = append(argv, "--", "/bin/sh", "-c", script, "sh", secret, other, filepath.Join(root, "b"))
	out, err := exec.Command(argv[0], argv[1:]...).CombinedOutput()
	if err != nil || strings.TrimSpace(string(out)) != "done" {
		t.Fatalf("jail: %v\n%s", err, out)
	}
	if ents, err := os.ReadDir(filepath.Join(root, "b")); err != nil || len(ents) != 1 {
		t.Fatalf("made on the former root: %v %v", ents, err)
	}
}

// P1-3: a job's own mirror under a masked repos dir stays readable inside
// the real bwrap jail; other repositories' mirrors stay hidden.
func TestRealJailReposDirKeepsOwnMirrorHidesOther(t *testing.T) {
	bwrap := bwrapOrSkip(t)
	base := os.Getenv("SPAWN_JAIL_TEST_ROOT")
	if base == "" {
		base, _ = os.UserHomeDir()
	}
	root, err := os.MkdirTemp(base, "spawn-jail-repos-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(root) })
	mk := func(rel string) string {
		p := filepath.Join(root, rel)
		if err := os.MkdirAll(p, 0o700); err != nil {
			t.Fatal(err)
		}
		return p
	}
	repos := mk("repos")
	mirror := mk("repos/spawn.git")
	if err := os.WriteFile(filepath.Join(mirror, "OWN-MARK"), []byte("own-mirror\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	other := mk("repos/other.git")
	if err := os.WriteFile(filepath.Join(other, "SECRET"), []byte("LEAK-other-repo"), 0o600); err != nil {
		t.Fatal(err)
	}
	state := mk("state")
	empty, emptyDir := filepath.Join(state, "jail-empty"), filepath.Join(state, "jail-empty.d")
	if err := EnsureEmptyFile(empty); err != nil {
		t.Fatal(err)
	}
	if err := EnsureEmptyDir(emptyDir); err != nil {
		t.Fatal(err)
	}
	dir := mk("l1/spawn-node/agent/job-0000000009.1")
	mk("l1/spawn-node/agent/job-0000000009.1/out")
	mk("l1/spawn-node/agent/job-0000000009.1/l0")
	home := mk("homes/claude")
	j := Jail{Bwrap: bwrap, Empty: empty, EmptyDir: emptyDir, Masks: []string{"/tmp", "/dev/shm", repos}}
	argv, err := j.mounts(Launch{Ask: tiers.Ask{Tier: tiers.L0, MB: 16}, Dir: dir, Home: home, Self: "/bin/sh",
		Mirror: mirror, Base: strings.Repeat("a", 40), Env: map[string]string{"PATH": "/usr/local/bin:/usr/bin:/bin", "HOME": home}})
	if err != nil {
		t.Fatalf("mounts over own mirror refused: %v", err)
	}
	script := `cat "` + filepath.Join(mirror, "OWN-MARK") + `" 2>/dev/null || echo OWN-MISSING
[ -e "` + filepath.Join(other, "SECRET") + `" ] && echo LEAK-other
echo RAN`
	argv = append(argv, "--", "/bin/sh", "-c", script)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, argv[0], argv[1:]...).CombinedOutput()
	s := string(out)
	if err != nil || !strings.Contains(s, "own-mirror") || !strings.Contains(s, "RAN") || strings.Contains(s, "LEAK") || strings.Contains(s, "OWN-MISSING") {
		t.Fatalf("repos mask jail wrong (err=%v): %s", err, s)
	}
}
