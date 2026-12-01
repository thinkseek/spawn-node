//go:build linux

package agentexec

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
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
// node.key reads empty, / is read-only (EROFS), /dev/shm and /tmp are
// empty, the L0 tmpfs takes writes up to --size and then ENOSPC, a host
// PID cannot be signalled, another engine's home is hidden, the job's out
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
	check := `r=$1; key=$2; other=$3; hostpid=$4
[ -s "$key" ] && echo key-readable >>"$r"
( : >/spawn-jail-test ) 2>/dev/null && echo root-writable >>"$r"
[ -n "$(ls -A /dev/shm 2>/dev/null)" ] && echo shm-visible >>"$r"
[ -n "$(ls -A /tmp 2>/dev/null)" ] && echo tmp-visible >>"$r"
[ -e "$other/auth.json" ] && echo other-home-visible >>"$r"
kill -0 "$hostpid" 2>/dev/null && echo host-pid-signalable >>"$r"
dd if=/dev/zero of="$TMPDIR/fill" bs=1048576 count=8 2>/dev/null && echo over-size-written >>"$r"
dd if=/dev/zero of="$TMPDIR/small" bs=1048576 count=1 2>/dev/null || echo l0-unwritable >>"$r"
echo done >>"$r"
`
	script := filepath.Join(root, "check.sh")
	if err := os.WriteFile(script, []byte(check), 0o700); err != nil {
		t.Fatal(err)
	}
	run := func(masks []string) string {
		res := filepath.Join(out, "res")
		_ = os.Remove(res)
		_ = os.RemoveAll(filepath.Join(out, HandoffFile))
		j := Jail{Bwrap: bwrap, Empty: empty, Masks: append(masks, "/tmp", "/dev/shm", homes)}
		argv, err := j.Argv(Launch{Ask: tiers.Ask{Tier: tiers.L0, MB: 4}, Dir: dir, Home: home, Self: self, Mirror: mirror, Base: baseCommit,
			Engine: []string{"/bin/sh", script, res, key, other, strconv.Itoa(hostPID)}, Visible: []string{script}})
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, argv[0], argv[1:]...)
		cmd.Env = []string{"PATH=/usr/local/bin:/usr/bin:/bin", "HOME=" + home, "GIT_AUTHOR_NAME=a", "GIT_AUTHOR_EMAIL=a@a",
			"GIT_COMMITTER_NAME=a", "GIT_COMMITTER_EMAIL=a@a", "GIT_CONFIG_NOSYSTEM=1"}
		o, err := cmd.CombinedOutput()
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
		t.Fatalf("no handoff from inside the jail: %v", err)
	}
	if got := run(nil); !strings.Contains(got, "key-readable") {
		t.Fatalf("mutation: without the state mask node.key stayed hidden: %s", got)
	}
}
