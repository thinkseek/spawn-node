package agentexec

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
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

// Review round 17 (P2-3): the report is read under the workspace only: a
// .spawn that is a symlink out of it, a report.md that is a symlink, or a
// FIFO is an empty report; a real one is copied.
func TestWriteReportRefusesSymlinkedSpawnDir(t *testing.T) {
	root := t.TempDir()
	outside := filepath.Join(root, "outside")
	_ = os.MkdirAll(outside, 0o700)
	_ = os.WriteFile(filepath.Join(outside, "report.md"), []byte("LEAK"), 0o600)
	_ = os.WriteFile(filepath.Join(outside, "secret"), []byte("LEAK"), 0o600)
	read := func(ws string) string {
		t.Helper()
		dst := filepath.Join(root, "report-out")
		if err := writeReport(ws, dst); err != nil {
			t.Fatal(err)
		}
		b, _ := os.ReadFile(dst)
		return string(b)
	}
	ws1 := filepath.Join(root, "ws1")
	_ = os.MkdirAll(ws1, 0o700)
	if err := os.Symlink(outside, filepath.Join(ws1, ".spawn")); err != nil {
		t.Fatal(err)
	}
	if got := read(ws1); got != "" {
		t.Fatalf("symlinked .spawn: %q", got)
	}
	ws2 := filepath.Join(root, "ws2")
	_ = os.MkdirAll(filepath.Join(ws2, ".spawn"), 0o700)
	if err := os.Symlink(filepath.Join(outside, "secret"), filepath.Join(ws2, ".spawn", "report.md")); err != nil {
		t.Fatal(err)
	}
	if got := read(ws2); got != "" {
		t.Fatalf("symlinked report.md: %q", got)
	}
	ws3 := filepath.Join(root, "ws3")
	_ = os.MkdirAll(filepath.Join(ws3, ".spawn"), 0o700)
	if err := syscall.Mkfifo(filepath.Join(ws3, ".spawn", "report.md"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := read(ws3); got != "" {
		t.Fatalf("FIFO report: %q", got)
	}
	ws4 := filepath.Join(root, "ws4")
	_ = os.MkdirAll(filepath.Join(ws4, ".spawn"), 0o700)
	_ = os.WriteFile(filepath.Join(ws4, ".spawn", "report.md"), []byte("done\n"), 0o600)
	if got := read(ws4); got != "done\n" {
		t.Fatalf("real report: %q", got)
	}
	ws5 := filepath.Join(root, "ws5")
	_ = os.MkdirAll(ws5, 0o700)
	if got := read(ws5); got != "" { // no .spawn at all
		t.Fatalf("no .spawn: %q", got)
	}
}
