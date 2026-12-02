package agentexec

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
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

// Review rounds 21 (P2-3) and 22 (P2-2), on every OS: git started in the
// held workspace stays there: a workspace whose .git is gone is an error,
// never the repository it sits in.
func TestWorkspaceGitNeverClimbs(t *testing.T) {
	root := t.TempDir()
	outer := gitRepo(t, root)
	dir := filepath.Join(root, "scratch")
	ws := filepath.Join(dir, "ws")
	gitRepo(t, ws)
	held, err := pinWorkspace(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer held.Close()
	if err := os.Rename(filepath.Join(ws, ".git"), filepath.Join(ws, ".git-aside")); err != nil {
		t.Fatal(err)
	}
	out, err := WrapOptions{}.gitIn(context.Background(), held, "rev-parse", "HEAD")
	if err == nil || strings.TrimSpace(string(out)) == outer {
		t.Fatalf("git without .git answered %q %v (outer %s)", out, err, outer)
	}
}

// Review rounds 23 (P2-2) and 24 (P2), on every OS: a .git that is a file
// naming another repository (gitdir:), or a symlink, never sends git
// there: git in the held workspace fails, and a hand-back of a workspace
// whose engine put one there fails, with no hand-back written.
func TestWorkspaceGitFileRedirectRefused(t *testing.T) {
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
	if err := os.RemoveAll(filepath.Join(ws, ".git")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(ws, ".git"), []byte("gitdir: "+filepath.Join(other, ".git")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	out, err := WrapOptions{}.gitIn(context.Background(), held, "rev-parse", "HEAD")
	if err == nil || strings.TrimSpace(string(out)) == otherHead {
		t.Fatalf("git through a .git file answered %q %v (other %s)", out, err, otherHead)
	}
	// A .git that is a symlink to a directory inside the workspace (one a
	// lookup below it would follow): refused too.
	dir2 := filepath.Join(root, "scratch2")
	ws2 := filepath.Join(dir2, "ws")
	gitRepo(t, ws2)
	if err := os.Rename(filepath.Join(ws2, ".git"), filepath.Join(ws2, "real-git")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("real-git", filepath.Join(ws2, ".git")); err != nil {
		t.Fatal(err)
	}
	held2, err := pinWorkspace(dir2)
	if err != nil {
		t.Fatal(err)
	}
	defer held2.Close()
	if out, err := (WrapOptions{}).gitIn(context.Background(), held2, "rev-parse", "HEAD"); err == nil {
		t.Fatalf("git through a .git symlink answered %q", out)
	}
	// The same, put there by the engine: the hand-back fails closed.
	mirror, base := wrapMirror(t)
	t.Setenv("GIT_AUTHOR_NAME", "a")
	t.Setenv("GIT_AUTHOR_EMAIL", "a@a")
	t.Setenv("GIT_COMMITTER_NAME", "a")
	t.Setenv("GIT_COMMITTER_EMAIL", "a@a")
	wdir, wout := t.TempDir(), t.TempDir()
	script := `rm -rf .git && printf 'gitdir: %s/.git\n' "$O" > .git && printf work > work.txt`
	var stderr strings.Builder
	code := Wrap(WrapOptions{Dir: wdir, Out: wout, Mirror: mirror, Base: base,
		Engine: []string{"/usr/bin/env", "O=" + other, "/bin/sh", "-c", script},
		Stdin:  strings.NewReader(""), Stdout: &strings.Builder{}, Stderr: &stderr})
	if code != WrapFailedExit {
		t.Fatalf("hand-back through a .git file: code %d %s", code, stderr.String())
	}
	if _, err := os.Stat(filepath.Join(wout, HandoffFile)); !os.IsNotExist(err) {
		t.Fatalf("a hand-back written: %v", err)
	}
	if h, _ := exec.Command("git", "-C", other, "rev-parse", "HEAD").Output(); strings.TrimSpace(string(h)) != otherHead {
		t.Fatalf("the other repository changed: %s", h)
	}
}
