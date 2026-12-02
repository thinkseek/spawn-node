//go:build !linux

package agentexec

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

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
	// git's repository the held one's, its work tree another (a real
	// directory): refused.
	other := t.TempDir()
	elsewhere := func(args ...string) ([]byte, error) {
		if slices.Contains(args, "--show-toplevel") {
			return []byte(other + "\n"), nil
		}
		return git(args...)
	}
	if err := held.check(elsewhere, head); err == nil {
		t.Fatal("another work tree passed")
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

// Review rounds 21 (P2-3, P2-4) and 24 (P2): while the workspace is
// renamed away and a decoy checkout put at its path, again and again, git
// (which turns its directories into paths) may answer from the decoy, but
// the hand-back's check, reading HEAD below the held Root, never passes
// such an answer; and while .spawn flips between the real directory and a
// symlink to another one, the report is never the other one's.
func TestWorkspaceGitAndReportAmidReplacement(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "scratch")
	ws := filepath.Join(dir, "ws")
	head := gitRepo(t, ws)
	decoy := filepath.Join(root, "decoy")
	decoyHead := gitRepo(t, decoy)
	os.MkdirAll(filepath.Join(ws, ".spawn"), 0o700)
	os.WriteFile(filepath.Join(ws, ".spawn", "report.md"), []byte("ORIGINAL"), 0o600)
	os.MkdirAll(filepath.Join(ws, "other"), 0o700)
	os.WriteFile(filepath.Join(ws, "other", "report.md"), []byte("LEAK"), 0o600)
	held, err := pinWorkspace(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer held.Close()
	stop, done := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(done)
		for i := 0; ; i++ {
			select {
			case <-stop:
				return
			default:
			}
			// The held workspace and the decoy trade places.
			os.Rename(ws, ws+".aside")
			os.Rename(decoy, ws)
			os.Rename(ws, decoy)
			os.Rename(ws+".aside", ws)
			// .spawn: the real directory, then a symlink to other/.
			held := ws
			if _, err := os.Stat(ws + ".aside"); err == nil {
				held = ws + ".aside"
			}
			os.Rename(filepath.Join(held, ".spawn"), filepath.Join(held, ".spawn-real"))
			os.Symlink("other", filepath.Join(held, ".spawn"))
			os.Remove(filepath.Join(held, ".spawn"))
			os.Rename(filepath.Join(held, ".spawn-real"), filepath.Join(held, ".spawn"))
		}
	}()
	o := WrapOptions{}
	git := func(args ...string) ([]byte, error) { return o.gitIn(context.Background(), held, args...) }
	ok := 0
	for i := 0; i < 30; i++ {
		out, err := o.gitIn(context.Background(), held, "rev-parse", "--verify", "-q", "HEAD")
		if got := strings.TrimSpace(string(out)); err == nil {
			if got != head && held.check(git, got) == nil {
				t.Fatalf("the check passed git's answer %s (decoy %s), held %s", got, decoyHead, head)
			}
			ok++
		}
		if b, _ := held.report(); string(b) == "LEAK" {
			t.Fatal("the report read through a symlinked .spawn")
		}
	}
	close(stop)
	<-done
	if ok == 0 {
		t.Fatal("git never ran in the held workspace")
	}
	if b, err := held.report(); err != nil || string(b) != "ORIGINAL" {
		t.Fatalf("report %q %v", b, err)
	}
}

// Review round 24 (P2): while the workspace's .git flips between the real
// directory, a symlink to another repository's and a .git file naming it,
// commits made through the held workspace land in its real .git or fail:
// the other repository never moves.
func TestWorkspaceGitDirReplacementNeverRedirects(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "scratch")
	ws := filepath.Join(dir, "ws")
	gitRepo(t, ws)
	other := filepath.Join(root, "other")
	otherHead := gitRepo(t, other)
	held, err := pinWorkspace(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer held.Close()
	t.Setenv("GIT_AUTHOR_NAME", "a")
	t.Setenv("GIT_AUTHOR_EMAIL", "a@a")
	t.Setenv("GIT_COMMITTER_NAME", "a")
	t.Setenv("GIT_COMMITTER_EMAIL", "a@a")
	dotGit, real := filepath.Join(ws, ".git"), filepath.Join(ws, ".git-real")
	stop, done := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(done)
		for {
			select {
			case <-stop:
				os.Remove(dotGit)
				os.Rename(real, dotGit)
				return
			default:
			}
			os.Rename(dotGit, real)
			os.Symlink(filepath.Join(other, ".git"), dotGit)
			os.Remove(dotGit)
			os.WriteFile(dotGit, []byte("gitdir: "+filepath.Join(other, ".git")+"\n"), 0o600)
			os.Remove(dotGit)
			os.Rename(real, dotGit)
		}
	}()
	o, made := WrapOptions{}, 0
	for i := 0; i < 30; i++ {
		if _, err := o.gitIn(context.Background(), held, "commit", "--allow-empty", "-qm", "x"); err == nil {
			made++
		}
	}
	close(stop)
	<-done
	if h, _ := exec.Command("git", "-C", other, "rev-parse", "HEAD").Output(); strings.TrimSpace(string(h)) != otherHead {
		t.Fatalf("a commit landed in the other repository: %s", h)
	}
	n, _ := exec.Command("git", "-C", ws, "rev-list", "--count", "HEAD").Output()
	if got := strings.TrimSpace(string(n)); got != strconv.Itoa(1+made) {
		t.Fatalf("%d commits made, the workspace has %s (1 before)", made, got)
	}
}
