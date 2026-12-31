package agentexec

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// copyReport reads ws's .spawn/report.md through the pinned-directory
// helpers and writes it to dst (the production report path).
func copyReport(ws, dst string) error {
	f, err := pinLast(ws)
	if err != nil {
		return err
	}
	defer f.Close()
	b, err := readReport(f)
	if err != nil {
		return err
	}
	return saveReport(b, dst)
}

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
		if err := copyReport(ws, dst); err != nil {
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
	go func() { done <- copyReport(ws, dst) }()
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
	gitRepo(t, ws) // a checkout: pinWorkspace pins its .git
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
	report, err := held.report()
	if err != nil {
		t.Fatal(err)
	}
	if err := saveReport(report, dst); err != nil {
		t.Fatal(err)
	}
	// The held directory's report (openat on Linux; elsewhere by where
	// the kernel says it is now): never the replacement's.
	if b, _ := os.ReadFile(dst); string(b) != "ORIGINAL" {
		t.Fatalf("report %q, want ORIGINAL", b)
	}
	if _, err := pinWorkspace(dir); err == nil {
		t.Fatal("a symlinked workspace pinned")
	}
}

// Review round 19 (P2-5): an engine that renames its workspace away,
// alone or with another checkout (its own commit and report) put at its
// path: the hand-back is still the workspace as checked out, its commit
// bundled with its report.
func TestWrapHandsBackRenamedWorkspace(t *testing.T) {
	mirror, base := wrapMirror(t)
	t.Setenv("GIT_AUTHOR_NAME", "a")
	t.Setenv("GIT_AUTHOR_EMAIL", "a@a")
	t.Setenv("GIT_COMMITTER_NAME", "a")
	t.Setenv("GIT_COMMITTER_EMAIL", "a@a")
	for _, decoy := range []bool{false, true} {
		dir, out := t.TempDir(), t.TempDir()
		ws := filepath.Join(dir, "ws")
		script := `set -e
mkdir -p .spawn && printf ORIGINAL > .spawn/report.md && printf work > work.txt
mv "$W" "$W.moved"
if [ "$DECOY" = 1 ]; then
  git clone -q --shared "$M" "$W" && cd "$W" && printf decoy > decoy.txt && git add decoy.txt && git commit -qm decoy
  mkdir .spawn && printf DECOY > .spawn/report.md
fi`
		d := "0"
		if decoy {
			d = "1"
		}
		var stderr bytes.Buffer
		code := Wrap(WrapOptions{Dir: dir, Out: out, Mirror: mirror, Base: base,
			Engine: []string{"/usr/bin/env", "W=" + ws, "M=" + mirror, "DECOY=" + d, "/bin/sh", "-c", script},
			Stdin:  strings.NewReader(""), Stdout: &bytes.Buffer{}, Stderr: &stderr})
		if code != 0 {
			t.Fatalf("decoy %v: code %d %s", decoy, code, stderr.String())
		}
		hb, err := os.ReadFile(filepath.Join(out, HandoffFile))
		if err != nil {
			t.Fatalf("decoy %v: %v %s", decoy, err, stderr.String())
		}
		var h Handoff
		if err := json.Unmarshal(hb, &h); err != nil {
			t.Fatal(err)
		}
		moved, _ := exec.Command("git", "-C", ws+".moved", "rev-parse", "HEAD").Output()
		if h.Head != strings.TrimSpace(string(moved)) || h.Head == base {
			t.Fatalf("decoy %v: head %s, the original workspace at %s", decoy, h.Head, moved)
		}
		if heads, err := exec.Command("git", "bundle", "list-heads", filepath.Join(out, BundleFile)).Output(); err != nil || !strings.Contains(string(heads), h.Head) {
			t.Fatalf("decoy %v: bundle heads %s %v", decoy, heads, err)
		}
		if tree, _ := exec.Command("git", "-C", ws+".moved", "ls-tree", "--name-only", h.Head).Output(); !strings.Contains(string(tree), "work.txt") || strings.Contains(string(tree), "decoy") {
			t.Fatalf("decoy %v: tree %s", decoy, tree)
		}
		if r, _ := os.ReadFile(filepath.Join(out, ReportFile)); string(r) != "ORIGINAL" {
			t.Fatalf("decoy %v: report %q", decoy, r)
		}
	}
}

// Review round 24 (P2): .spawn is the hand-back channel, never work: what
// the engine itself staged there is unstaged before the commit (pathspecs
// from the work tree's top, wherever git runs), its other work committed.
func TestWrapNeverCommitsSpawn(t *testing.T) {
	mirror, base := wrapMirror(t)
	t.Setenv("GIT_AUTHOR_NAME", "a")
	t.Setenv("GIT_AUTHOR_EMAIL", "a@a")
	t.Setenv("GIT_COMMITTER_NAME", "a")
	t.Setenv("GIT_COMMITTER_EMAIL", "a@a")
	dir, out := t.TempDir(), t.TempDir()
	script := `mkdir -p .spawn sub && printf REPORT > .spawn/report.md && git add -f .spawn && printf work > sub/work.txt`
	var stderr bytes.Buffer
	code := Wrap(WrapOptions{Dir: dir, Out: out, Mirror: mirror, Base: base, Engine: []string{"/bin/sh", "-c", script},
		Stdin: strings.NewReader(""), Stdout: &bytes.Buffer{}, Stderr: &stderr})
	if code != 0 {
		t.Fatalf("code %d %s", code, stderr.String())
	}
	hb, err := os.ReadFile(filepath.Join(out, HandoffFile))
	if err != nil {
		t.Fatal(err)
	}
	var h Handoff
	if err := json.Unmarshal(hb, &h); err != nil {
		t.Fatal(err)
	}
	tree, err := exec.Command("git", "-C", filepath.Join(dir, "ws"), "ls-tree", "-r", "--name-only", h.Head).Output()
	if err != nil || !strings.Contains(string(tree), "sub/work.txt") || strings.Contains(string(tree), ".spawn") {
		t.Fatalf("committed tree %q %v", tree, err)
	}
	if r, _ := os.ReadFile(filepath.Join(out, ReportFile)); string(r) != "REPORT" {
		t.Fatalf("report %q", r)
	}
}

func TestWrapExcludesReportFromEngineCommit(t *testing.T) {
	mirror, base := wrapMirror(t)
	t.Setenv("GIT_AUTHOR_NAME", "a")
	t.Setenv("GIT_AUTHOR_EMAIL", "a@a")
	t.Setenv("GIT_COMMITTER_NAME", "a")
	t.Setenv("GIT_COMMITTER_EMAIL", "a@a")
	dir, out := t.TempDir(), t.TempDir()
	script := `mkdir -p .spawn && printf REPORT > .spawn/report.md && printf work > work.txt && git add -A && git commit -q -m "agent work"`
	var stderr bytes.Buffer
	code := Wrap(WrapOptions{Dir: dir, Out: out, Mirror: mirror, Base: base, Engine: []string{"/bin/sh", "-c", script},
		Stdin: strings.NewReader(""), Stdout: &bytes.Buffer{}, Stderr: &stderr})
	if code != 0 {
		t.Fatalf("code %d %s", code, stderr.String())
	}
	hb, err := os.ReadFile(filepath.Join(out, HandoffFile))
	if err != nil {
		t.Fatal(err)
	}
	var h Handoff
	if err := json.Unmarshal(hb, &h); err != nil {
		t.Fatal(err)
	}
	tree, err := exec.Command("git", "-C", filepath.Join(dir, "ws"), "ls-tree", "-r", "--name-only", h.Head).Output()
	if err != nil || !strings.Contains(string(tree), "work.txt") || strings.Contains(string(tree), ".spawn/report.md") {
		t.Fatalf("committed tree %q %v", tree, err)
	}
	if r, _ := os.ReadFile(filepath.Join(out, ReportFile)); string(r) != "REPORT" {
		t.Fatalf("report %q", r)
	}
}

// wrapMirrorWithTrackedReport builds a bare mirror whose base commit tracks
// .spawn/report.md with the given content, returning mirror and base SHA.
func wrapMirrorWithTrackedReport(t *testing.T, report string) (mirror, base string) {
	t.Helper()
	if _, err := exec.LookPath("git"); err != nil {
		t.Fatal("no git")
	}
	src := t.TempDir()
	mustGit := func(args ...string) {
		t.Helper()
		if o, err := exec.Command("git", append([]string{"-C", src}, args...)...).CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v %s", args, err, o)
		}
	}
	mustGit("init", "-q")
	mustGit("config", "user.name", "t")
	mustGit("config", "user.email", "t@t")
	if err := os.MkdirAll(filepath.Join(src, ".spawn"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(src, ".spawn", "report.md"), []byte(report), 0o644); err != nil {
		t.Fatal(err)
	}
	mustGit("add", ".spawn/report.md")
	mustGit("commit", "-q", "-m", "base with report")
	mirror = filepath.Join(t.TempDir(), "m.git")
	if o, err := exec.Command("git", "clone", "-q", "--bare", src, mirror).CombinedOutput(); err != nil {
		t.Fatalf("clone: %v %s", err, o)
	}
	b, err := exec.Command("git", "-C", mirror, "rev-parse", "HEAD").Output()
	if err != nil {
		t.Fatal(err)
	}
	return mirror, strings.TrimSpace(string(b))
}

// A tracked .spawn/report.md unchanged at base when head == base is the
// repo's stale file, not the agent's report: the handed-back report is empty.
func TestWrapStaleTrackedReportAtBaseIsEmpty(t *testing.T) {
	mirror, base := wrapMirrorWithTrackedReport(t, "STALE-REPORT\n")
	t.Setenv("GIT_AUTHOR_NAME", "a")
	t.Setenv("GIT_AUTHOR_EMAIL", "a@a")
	t.Setenv("GIT_COMMITTER_NAME", "a")
	t.Setenv("GIT_COMMITTER_EMAIL", "a@a")
	dir, out := t.TempDir(), t.TempDir()
	var stderr bytes.Buffer
	code := Wrap(WrapOptions{Dir: dir, Out: out, Mirror: mirror, Base: base,
		Engine: []string{"/bin/sh", "-c", "true"},
		Stdin:  strings.NewReader(""), Stdout: &bytes.Buffer{}, Stderr: &stderr})
	if code != 0 {
		t.Fatalf("code %d %s", code, stderr.String())
	}
	hb, err := os.ReadFile(filepath.Join(out, HandoffFile))
	mustOK(t, err)
	var h Handoff
	mustOK(t, json.Unmarshal(hb, &h))
	if h.Head != base {
		t.Fatalf("head %s, want base %s", h.Head, base)
	}
	r, err := os.ReadFile(filepath.Join(out, ReportFile))
	mustOK(t, err)
	if len(r) != 0 {
		t.Fatalf("stale base report copied: %q, want empty", r)
	}
}

// An agent that rewrites .spawn/report.md while head stays at base keeps its
// new report.
func TestWrapModifiedTrackedReportAtBaseKept(t *testing.T) {
	mirror, base := wrapMirrorWithTrackedReport(t, "STALE-REPORT\n")
	t.Setenv("GIT_AUTHOR_NAME", "a")
	t.Setenv("GIT_AUTHOR_EMAIL", "a@a")
	t.Setenv("GIT_COMMITTER_NAME", "a")
	t.Setenv("GIT_COMMITTER_EMAIL", "a@a")
	dir, out := t.TempDir(), t.TempDir()
	var stderr bytes.Buffer
	code := Wrap(WrapOptions{Dir: dir, Out: out, Mirror: mirror, Base: base,
		Engine: []string{"/bin/sh", "-c", "printf 'FRESH-REPORT\\n' > .spawn/report.md"},
		Stdin:  strings.NewReader(""), Stdout: &bytes.Buffer{}, Stderr: &stderr})
	if code != 0 {
		t.Fatalf("code %d %s", code, stderr.String())
	}
	hb, err := os.ReadFile(filepath.Join(out, HandoffFile))
	mustOK(t, err)
	var h Handoff
	mustOK(t, json.Unmarshal(hb, &h))
	if h.Head != base {
		t.Fatalf("head %s, want base %s", h.Head, base)
	}
	r, err := os.ReadFile(filepath.Join(out, ReportFile))
	mustOK(t, err)
	if string(r) != "FRESH-REPORT\n" {
		t.Fatalf("report %q, want FRESH-REPORT", r)
	}
}

// A repository whose .gitignore ignores .spawn/ must still hand back cleanly
// without git add rejecting the :(top,exclude).spawn negative pathspec.
func TestWrapHandsBackWhenDotSpawnGitignored(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Fatal("no git")
	}
	src := t.TempDir()
	mustGit := func(args ...string) {
		t.Helper()
		if o, err := exec.Command("git", append([]string{"-C", src}, args...)...).CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v %s", args, err, o)
		}
	}
	mustGit("init", "-q")
	mustGit("config", "user.name", "t")
	mustGit("config", "user.email", "t@t")
	mustOK(t, os.WriteFile(filepath.Join(src, ".gitignore"), []byte(".spawn/\n!.spawn/keep.txt\n"), 0o644))
	mustGit("add", ".gitignore")
	mustGit("commit", "-q", "-m", "base ignoring .spawn")
	mirror := filepath.Join(t.TempDir(), "m.git")
	if o, err := exec.Command("git", "clone", "-q", "--bare", src, mirror).CombinedOutput(); err != nil {
		t.Fatalf("clone: %v %s", err, o)
	}
	baseOut, err := exec.Command("git", "-C", mirror, "rev-parse", "HEAD").Output()
	mustOK(t, err)
	base := strings.TrimSpace(string(baseOut))

	t.Setenv("GIT_AUTHOR_NAME", "a")
	t.Setenv("GIT_AUTHOR_EMAIL", "a@a")
	t.Setenv("GIT_COMMITTER_NAME", "a")
	t.Setenv("GIT_COMMITTER_EMAIL", "a@a")
	dir, out := t.TempDir(), t.TempDir()
	script := `mkdir -p .spawn && printf 'REPORT\n' > .spawn/report.md && printf 'keep\n' > .spawn/keep.txt && printf 'work\n' > work.txt`
	var stderr bytes.Buffer
	code := Wrap(WrapOptions{
		Dir: dir, Out: out, Mirror: mirror, Base: base,
		Engine: []string{"/bin/sh", "-c", script},
		Stdin:  strings.NewReader(""), Stdout: &bytes.Buffer{}, Stderr: &stderr,
	})
	if code != 0 {
		t.Fatalf("code %d stderr=%s", code, stderr.String())
	}
	hb, err := os.ReadFile(filepath.Join(out, HandoffFile))
	mustOK(t, err)
	var h Handoff
	mustOK(t, json.Unmarshal(hb, &h))
	if h.Head == base {
		t.Fatalf("expected uncommitted work.txt to be committed, head stayed at base %s", base)
	}
	tree, err := exec.Command("git", "-C", filepath.Join(dir, "ws"), "ls-tree", "-r", "--name-only", h.Head).Output()
	mustOK(t, err)
	if !strings.Contains(string(tree), "work.txt") || strings.Contains(string(tree), ".spawn") {
		t.Fatalf("committed tree %q: want work.txt and no .spawn entries", tree)
	}
	r, err := os.ReadFile(filepath.Join(out, ReportFile))
	mustOK(t, err)
	if string(r) != "REPORT\n" {
		t.Fatalf("report %q, want REPORT\\n", r)
	}
}
