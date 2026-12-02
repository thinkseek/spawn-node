package agentexec

import (
	"context"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// N252 round 26 (git 2.20.1): a git older than 2.31 may print the GIT_DIR
// and GIT_COMMON_DIR it was given (/proc/self/fd/<n>) back unresolved.
// check accepts exactly the descriptor path start gave the git it just
// started, never another /proc/self/fd/<m> nor another directory, and
// still checks the work tree and HEAD.
func TestCheckAcceptsExactFDPathOnly(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "scratch")
	head := gitRepo(t, filepath.Join(dir, "ws"))
	other := filepath.Join(root, "other")
	gitRepo(t, other)
	held, err := pinWorkspace(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer held.Close()
	real := func(args ...string) ([]byte, error) { return WrapOptions{}.gitIn(context.Background(), held, args...) }
	if err := held.check(real, head); err != nil {
		t.Fatalf("git as it is: %v", err)
	}
	// An older git: its git directories answered as the descriptor path
	// it was given (that git run for real, through start).
	answering := func(answer func(given string) string) func(...string) ([]byte, error) {
		return func(args ...string) ([]byte, error) {
			out, err := real(args...)
			if err != nil || args[len(args)-1] == "--show-toplevel" {
				return out, err
			}
			return []byte(answer(held.fdPath) + "\n"), nil
		}
	}
	exact := answering(func(given string) string { return given })
	if err := held.check(exact, head); err != nil {
		t.Fatalf("the exact descriptor path: %v", err)
	}
	if err := held.check(exact, strings.Repeat("0", 40)); err == nil {
		t.Fatal("another HEAD passed")
	}
	another := answering(func(given string) string {
		n, _ := strconv.Atoi(strings.TrimPrefix(given, "/proc/self/fd/"))
		return "/proc/self/fd/" + strconv.Itoa(n+1)
	})
	if err := held.check(another, head); err == nil {
		t.Fatal("another descriptor path passed")
	}
	elsewhere := answering(func(string) string { return filepath.Join(other, ".git") })
	if err := held.check(elsewhere, head); err == nil {
		t.Fatal("another repository passed")
	}
	// Not from a git just started (no descriptor given): the path is
	// never taken on trust.
	stale := func(args ...string) ([]byte, error) {
		if args[len(args)-1] == "--show-toplevel" {
			return real(args...)
		}
		return []byte("/proc/self/fd/4\n"), nil
	}
	if err := held.check(stale, head); err == nil {
		t.Fatal("a descriptor path from no git started passed")
	}
	if _, err := os.Stat(filepath.Join(dir, "ws", ".git")); err != nil {
		t.Fatal(err)
	}
}
