package agentexec

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// wrapMirror is a bare mirror with one commit, and that commit.
func wrapMirror(t *testing.T) (mirror, base string) {
	t.Helper()
	if _, err := exec.LookPath("git"); err != nil {
		t.Fatal("no git")
	}
	src := t.TempDir()
	for _, a := range [][]string{{"init", "-q"}, {"-c", "user.name=t", "-c", "user.email=t@t", "commit", "-q", "--allow-empty", "-m", "b"}} {
		if o, err := exec.Command("git", append([]string{"-C", src}, a...)...).CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v %s", a, err, o)
		}
	}
	mirror = filepath.Join(t.TempDir(), "m.git")
	if o, err := exec.Command("git", "clone", "-q", "--bare", src, mirror).CombinedOutput(); err != nil {
		t.Fatalf("%v %s", err, o)
	}
	b, _ := exec.Command("git", "-C", mirror, "rev-parse", "HEAD").Output()
	return mirror, strings.TrimSpace(string(b))
}

// Review round 13 (P2-5): an engine that cannot be started leaves no
// hand-back (no exit status is made up); one that ran and exited does.
func TestWrapEngineStartFailureWritesNoHandBack(t *testing.T) {
	mirror, base := wrapMirror(t)
	t.Setenv("GIT_AUTHOR_NAME", "a")
	t.Setenv("GIT_AUTHOR_EMAIL", "a@a")
	t.Setenv("GIT_COMMITTER_NAME", "a")
	t.Setenv("GIT_COMMITTER_EMAIL", "a@a")
	run := func(engine ...string) (int, string, string) {
		dir, out := t.TempDir(), t.TempDir()
		var stderr bytes.Buffer
		code := Wrap(WrapOptions{Dir: dir, Out: out, Mirror: mirror, Base: base, Engine: engine,
			Stdin: strings.NewReader(""), Stdout: &bytes.Buffer{}, Stderr: &stderr})
		return code, out, stderr.String()
	}
	code, out, stderr := run(filepath.Join(t.TempDir(), "no-such-engine"))
	if code != WrapFailedExit || !strings.Contains(stderr, "start ") {
		t.Fatalf("code %d stderr %q", code, stderr)
	}
	if _, err := os.Stat(filepath.Join(out, HandoffFile)); !os.IsNotExist(err) {
		t.Fatalf("a hand-back for an engine that never started: %v", err)
	}
	code, out, stderr = run("/bin/sh", "-c", "exit 3")
	if code != 3 {
		t.Fatalf("code %d stderr %q", code, stderr)
	}
	if _, err := os.Stat(filepath.Join(out, HandoffFile)); err != nil {
		t.Fatalf("no hand-back for an engine that ran: %v", err)
	}
}
