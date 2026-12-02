//go:build linux

package agentexec

import (
	"context"
	"encoding/json"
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

	"github.com/thinkseek/spawn-node/tiers"
)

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

// Review rounds 26 (P2-1) and 27: in the real jail (bwrap --unshare-pid
// --proc /proc), an engine that leaves detached background processes
// behind and exits at once does not keep them running through the
// hand-back: agent-wrap (pid 2 there) kills and waits for them first. One
// writes late.txt into the workspace from 100 ms on (every 20 ms) and
// touches out/beat every 10 ms: on an L1 job (its workspace kept after
// the jail) late.txt is in neither the workspace nor the commit handed
// back (HEAD is the base), and the last beat is before handoff.json.
func TestJailQuiescesLeftoverEngineChild(t *testing.T) {
	bwrap := bwrapOrSkip(t)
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
	self := filepath.Join(mk("bin"), "spawn-node")
	if err := os.WriteFile(self, bin, 0o700); err != nil {
		t.Fatal(err)
	}
	engine := `o=$1
nohup sh -c 'while :; do touch "$1/beat"; sleep 0.01; done' sh "$o" </dev/null >/dev/null 2>&1 &
nohup sh -c 'sleep 0.1; while :; do echo late >>late.txt; sleep 0.02; done' </dev/null >/dev/null 2>&1 &
nohup sleep 60 </dev/null >/dev/null 2>&1 &
while [ ! -e "$o/beat" ]; do sleep 0.01; done
exit 0
`
	j := Jail{Bwrap: bwrap, Empty: empty, EmptyDir: emptyDir, Masks: []string{state, "/tmp", "/dev/shm", homes}}
	argv, err := j.Argv(Launch{Ask: tiers.Ask{Tier: tiers.L1, MB: 4}, Dir: dir, Home: home, Self: self, Mirror: mirror, Base: baseCommit,
		Engine: []string{"/bin/sh", "-c", engine, "sh", out},
		Env: map[string]string{"PATH": "/usr/local/bin:/usr/bin:/bin", "HOME": home, "GIT_AUTHOR_NAME": "a", "GIT_AUTHOR_EMAIL": "a@a",
			"GIT_COMMITTER_NAME": "a", "GIT_COMMITTER_EMAIL": "a@a"}})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, argv[0], argv[1:]...)
	cmd.Env = []string{"PATH=/usr/local/bin:/usr/bin:/bin"}
	start := time.Now()
	o, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("jailed agent-wrap: %v\n%s", err, o)
	}
	if time.Since(start) > 30*time.Second {
		t.Fatalf("waited on the leftover sleep: %v", time.Since(start))
	}
	hi, err := os.Stat(filepath.Join(out, HandoffFile))
	if err != nil {
		t.Fatalf("no hand-back: %v\n%s", err, o)
	}
	bi, err := os.Stat(filepath.Join(out, "beat"))
	if err != nil {
		t.Fatalf("the leftover never ran: %v\n%s", err, o)
	}
	if !bi.ModTime().Before(hi.ModTime()) {
		t.Fatalf("the leftover ran on through the hand-back: beat %v, handoff %v", bi.ModTime(), hi.ModTime())
	}
	time.Sleep(100 * time.Millisecond)
	if bi2, err := os.Stat(filepath.Join(out, "beat")); err != nil || !bi2.ModTime().Equal(bi.ModTime()) {
		t.Fatalf("the leftover outlived the jail: %v", err)
	}
	ws := filepath.Join(ScratchDir(dir, tiers.L1), "ws")
	if _, err := os.Stat(filepath.Join(ws, ".git")); err != nil {
		t.Fatalf("the L1 workspace is gone: %v", err)
	}
	if _, err := os.Stat(filepath.Join(ws, "late.txt")); !os.IsNotExist(err) {
		t.Fatalf("a leftover wrote the workspace after the engine exited: %v", err)
	}
	b, err = os.ReadFile(filepath.Join(out, HandoffFile))
	if err != nil {
		t.Fatal(err)
	}
	var h Handoff
	if err := json.Unmarshal(b, &h); err != nil || h.Head != baseCommit || h.BundleBytes != 0 {
		t.Fatalf("handed back %s %v (base %s)", b, err, baseCommit)
	}
}
