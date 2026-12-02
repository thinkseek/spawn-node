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
	held2, err := pinWorkspace(dir2)
	if err != nil {
		t.Fatal(err)
	}
	defer held2.Close()
	if err := os.Rename(filepath.Join(ws2, ".git"), filepath.Join(ws2, "real-git")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("real-git", filepath.Join(ws2, ".git")); err != nil {
		t.Fatal(err)
	}
	// Pinned through a symlink: refused at once.
	if h, err := pinWorkspace(dir2); err == nil {
		h.Close()
		t.Fatal("a workspace whose .git is a symlink was pinned")
	}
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

// Review round 25 (P2-2), on every OS: a .git whose commondir names
// another repository, a symlinked .git/objects (or refs, HEAD, config),
// or a .git swapped for another directory, never sends git there: git in
// the held workspace fails, and a hand-back whose engine did it fails
// with no hand-back written, the other repository untouched.
func TestWorkspaceGitInternalsRefused(t *testing.T) {
	root := t.TempDir()
	other := filepath.Join(root, "other")
	otherHead := gitRepo(t, other)
	otherGit := filepath.Join(other, ".git")
	for _, c := range []struct {
		name   string
		tamper func(gitDir string) error
	}{
		{"commondir", func(g string) error { return os.WriteFile(filepath.Join(g, "commondir"), []byte(otherGit+"\n"), 0o600) }},
		{"objects", func(g string) error {
			return replaceWithLink(filepath.Join(g, "objects"), filepath.Join(otherGit, "objects"))
		}},
		{"refs", func(g string) error {
			return replaceWithLink(filepath.Join(g, "refs"), filepath.Join(otherGit, "refs"))
		}},
		{"HEAD", func(g string) error {
			return replaceWithLink(filepath.Join(g, "HEAD"), filepath.Join(otherGit, "HEAD"))
		}},
		{"config", func(g string) error {
			return replaceWithLink(filepath.Join(g, "config"), filepath.Join(otherGit, "config"))
		}},
		{"objects a file", func(g string) error {
			if err := os.RemoveAll(filepath.Join(g, "objects")); err != nil {
				return err
			}
			return os.WriteFile(filepath.Join(g, "objects"), nil, 0o600)
		}},
		{"swapped .git", func(g string) error {
			if err := os.Rename(g, g+"-aside"); err != nil {
				return err
			}
			return exec.Command("cp", "-R", g+"-aside", g).Run()
		}},
	} {
		dir := filepath.Join(root, "scratch-"+strings.ReplaceAll(c.name, " ", "-"))
		ws := filepath.Join(dir, "ws")
		gitRepo(t, ws)
		held, err := pinWorkspace(dir)
		if err != nil {
			t.Fatal(err)
		}
		if err := c.tamper(filepath.Join(ws, ".git")); err != nil {
			t.Fatal(err)
		}
		if out, err := (WrapOptions{}).gitIn(context.Background(), held, "rev-parse", "HEAD"); err == nil {
			t.Errorf("%s: git answered %q", c.name, out)
		}
		held.Close()
		if c.name != "swapped .git" {
			if h, err := pinWorkspace(dir); err == nil {
				h.Close()
				t.Errorf("%s: pinned", c.name)
			}
		}
	}
	// Put there by the engine: the hand-back fails closed, the other
	// repository untouched.
	mirror, base := wrapMirror(t)
	t.Setenv("GIT_AUTHOR_NAME", "a")
	t.Setenv("GIT_AUTHOR_EMAIL", "a@a")
	t.Setenv("GIT_COMMITTER_NAME", "a")
	t.Setenv("GIT_COMMITTER_EMAIL", "a@a")
	for _, script := range []string{
		`printf '%s/.git\n' "$O" > .git/commondir && printf work > work.txt`,
		`rm -rf .git/objects && ln -s "$O/.git/objects" .git/objects && printf work > work.txt`,
	} {
		wdir, wout := t.TempDir(), t.TempDir()
		var stderr strings.Builder
		code := Wrap(WrapOptions{Dir: wdir, Out: wout, Mirror: mirror, Base: base,
			Engine: []string{"/usr/bin/env", "O=" + other, "/bin/sh", "-c", script},
			Stdin:  strings.NewReader(""), Stdout: &strings.Builder{}, Stderr: &stderr})
		if code != WrapFailedExit {
			t.Fatalf("%s: code %d %s", script, code, stderr.String())
		}
		if _, err := os.Stat(filepath.Join(wout, HandoffFile)); !os.IsNotExist(err) {
			t.Fatalf("%s: a hand-back written: %v", script, err)
		}
	}
	if h, _ := exec.Command("git", "-C", other, "rev-parse", "HEAD").Output(); strings.TrimSpace(string(h)) != otherHead {
		t.Fatalf("the other repository changed: %s", h)
	}
	if o, err := exec.Command("git", "-C", other, "status", "--porcelain").Output(); err != nil || len(o) != 0 {
		t.Fatalf("the other repository's work tree or index changed: %q %v", o, err)
	}
}

// replaceWithLink replaces p by a symlink to target.
func replaceWithLink(p, target string) error {
	if err := os.RemoveAll(p); err != nil {
		return err
	}
	return os.Symlink(target, p)
}
