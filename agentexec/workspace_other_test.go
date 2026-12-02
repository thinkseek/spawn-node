//go:build !linux

package agentexec

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// gitRepo makes a repository with one commit at dir and returns its HEAD.
func gitRepo(t *testing.T, dir string) string {
	t.Helper()
	for _, a := range [][]string{{"init", "-q", dir}, {"-C", dir, "-c", "user.name=t", "-c", "user.email=t@t", "commit", "-q", "--allow-empty", "-m", "c " + dir}} {
		if o, err := exec.Command("git", a...).CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v %s", a, err, o)
		}
	}
	b, _ := exec.Command("git", "-C", dir, "rev-parse", "HEAD").Output()
	return strings.TrimSpace(string(b))
}

// Review round 20 (P2-4): without openat in syscall, the workspace is read
// below an os.Root held from before the engine ran: the report of the
// workspace held whatever was renamed or put at its path, never through a
// symlink, never blocking on a FIFO. git, given a path, is checked
// against the held workspace: git working in another repository, or a
// HEAD other than the held one's, is refused.
func TestWorkspaceRootReportAndGitCheck(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "scratch")
	ws := filepath.Join(dir, "ws")
	head := gitRepo(t, ws)
	decoyHead := gitRepo(t, filepath.Join(root, "decoy"))
	held, err := pinWorkspace(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer held.Close()
	o := WrapOptions{}
	git := func(args ...string) ([]byte, error) { return o.gitIn(context.Background(), held, args...) }
	if err := held.check(git, head); err != nil {
		t.Fatalf("the workspace held: %v", err)
	}
	// Renamed away, a decoy checkout at its path: still the one held.
	os.MkdirAll(filepath.Join(ws, ".spawn"), 0o700)
	os.WriteFile(filepath.Join(ws, ".spawn", "report.md"), []byte("ORIGINAL"), 0o600)
	if err := os.Rename(ws, ws+".moved"); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(filepath.Join(root, "decoy"), ws); err != nil {
		t.Fatal(err)
	}
	os.MkdirAll(filepath.Join(ws, ".spawn"), 0o700)
	os.WriteFile(filepath.Join(ws, ".spawn", "report.md"), []byte("DECOY"), 0o600)
	if b, err := held.report(); err != nil || string(b) != "ORIGINAL" {
		t.Fatalf("report %q %v", b, err)
	}
	if err := held.check(git, head); err != nil {
		t.Fatalf("renamed: %v", err)
	}
	if out, err := git("rev-parse", "HEAD"); err != nil || strings.TrimSpace(string(out)) != head {
		t.Fatalf("git ran in %q %v", out, err)
	}
	// git answering from the decoy (a swap between the lookup and its
	// chdir), or another HEAD: refused.
	decoyGit := func(args ...string) ([]byte, error) { return o.git(context.Background(), ws, args...) }
	if err := held.check(decoyGit, ""); err == nil {
		t.Fatal("git in the decoy passed")
	}
	if err := held.check(git, decoyHead); err == nil {
		t.Fatal("another HEAD passed")
	}
	// A symlinked .spawn (to a directory inside), a symlinked report, a
	// FIFO: no report, at once.
	moved := ws + ".moved"
	os.Rename(filepath.Join(moved, ".spawn"), filepath.Join(moved, "elsewhere"))
	os.Symlink("elsewhere", filepath.Join(moved, ".spawn"))
	if b, _ := held.report(); len(b) != 0 {
		t.Fatalf("symlinked .spawn %q", b)
	}
	os.Remove(filepath.Join(moved, ".spawn"))
	os.Rename(filepath.Join(moved, "elsewhere"), filepath.Join(moved, ".spawn"))
	os.Remove(filepath.Join(moved, ".spawn", "report.md"))
	os.WriteFile(filepath.Join(moved, "outside.md"), []byte("LEAK"), 0o600)
	os.Symlink("../outside.md", filepath.Join(moved, ".spawn", "report.md"))
	if b, _ := held.report(); len(b) != 0 {
		t.Fatalf("symlinked report %q", b)
	}
	os.Remove(filepath.Join(moved, ".spawn", "report.md"))
	if err := syscall.Mkfifo(filepath.Join(moved, ".spawn", "report.md"), 0o600); err != nil {
		t.Fatal(err)
	}
	done := make(chan []byte, 1)
	go func() { b, _ := held.report(); done <- b }()
	select {
	case b := <-done:
		if len(b) != 0 {
			t.Fatalf("FIFO report %q", b)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("blocked on a FIFO")
	}
	// The held workspace gone, another made where it was: never taken for
	// it.
	os.RemoveAll(moved)
	gitRepo(t, moved)
	if p, err := held.path(); err == nil {
		t.Fatalf("a removed workspace found at %s", p)
	}
	if err := held.check(git, head); err == nil {
		t.Fatal("a removed workspace passed")
	}
}

// Review round 20 (P2-4): HEAD read below the Root through a branch, loose
// or packed.
func TestRootHeadFollowsRefs(t *testing.T) {
	ws := t.TempDir()
	head := gitRepo(t, ws)
	r, err := os.OpenRoot(ws)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	if h, err := rootHead(r); err != nil || h != head {
		t.Fatalf("loose: %q %v", h, err)
	}
	if o, err := exec.Command("git", "-C", ws, "pack-refs", "--all").CombinedOutput(); err != nil {
		t.Fatalf("%v %s", err, o)
	}
	if h, err := rootHead(r); err != nil || h != head {
		t.Fatalf("packed: %q %v", h, err)
	}
}
