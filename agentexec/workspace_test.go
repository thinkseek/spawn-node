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
