package agentexec

import (
	"bytes"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"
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

// Review round 18 (P2-3): a FIFO as .spawn, or as the out directory the
// node reads, fails at once: an empty report, a refused out file; never
// a wait on the pipe.
func TestReportAndOutFIFONeverBlock(t *testing.T) {
	root := t.TempDir()
	ws := filepath.Join(root, "ws")
	_ = os.MkdirAll(ws, 0o700)
	if err := syscall.Mkfifo(filepath.Join(ws, ".spawn"), 0o600); err != nil {
		t.Fatal(err)
	}
	dst := filepath.Join(root, "report")
	done := make(chan error, 1)
	go func() { done <- writeReport(ws, dst) }()
	select {
	case err := <-done:
		if b, _ := os.ReadFile(dst); err != nil || len(b) != 0 {
			t.Fatalf("FIFO .spawn: %v %q", err, b)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("blocked on a FIFO .spawn")
	}
	jobDir := filepath.Join(root, "job")
	_ = os.MkdirAll(jobDir, 0o700)
	if err := syscall.Mkfifo(filepath.Join(jobDir, "out"), 0o600); err != nil {
		t.Fatal(err)
	}
	go func() { _, err := readOut(jobDir, HandoffFile, 1<<10); done <- err }()
	select {
	case err := <-done:
		if !errors.Is(err, ErrOutFile) {
			t.Fatalf("FIFO out: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("blocked on a FIFO out")
	}
}

// Review round 18 (P2-4): the workspace is held from its checkout: moved
// aside and replaced by a symlink to another directory with its own
// .spawn/report.md while the engine runs, the report is still the one in
// the workspace held.
func TestReportReadFromPinnedWorkspace(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "scratch")
	ws := filepath.Join(dir, "ws")
	_ = os.MkdirAll(filepath.Join(ws, ".spawn"), 0o700)
	_ = os.WriteFile(filepath.Join(ws, ".spawn", "report.md"), []byte("ORIGINAL"), 0o600)
	other := filepath.Join(root, "other")
	_ = os.MkdirAll(filepath.Join(other, ".spawn"), 0o700)
	_ = os.WriteFile(filepath.Join(other, ".spawn", "report.md"), []byte("LEAK"), 0o600)
	held, err := pinWorkspace(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer held.Close()
	if err := os.Rename(ws, ws+"-aside"); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(other, ws); err != nil {
		t.Fatal(err)
	}
	dst := filepath.Join(root, "report")
	if err := writeReportFromDir(held, dst); err != nil {
		t.Fatal(err)
	}
	// Linux (openat on the held descriptor): the original report; where
	// openat is missing the step is refused (an empty report). Never the
	// replacement's.
	want := "ORIGINAL"
	if runtime.GOOS != "linux" {
		want = ""
	}
	if b, _ := os.ReadFile(dst); string(b) != want {
		t.Fatalf("report %q, want %q", b, want)
	}
	if _, err := pinWorkspace(dir); err == nil {
		t.Fatal("a symlinked workspace pinned")
	}
}
