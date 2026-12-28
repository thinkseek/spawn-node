package agentexec

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestReadFileTailRejectsSymlinkFIFOAndSymlinkedParent(t *testing.T) {
	root := t.TempDir()
	canary := filepath.Join(root, "canary.jsonl")
	if err := os.WriteFile(canary, []byte("CANARY-DO-NOT-READ"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(root, "link.jsonl")
	if err := os.Symlink(canary, link); err != nil {
		t.Fatal(err)
	}
	fifo := filepath.Join(root, "fifo.jsonl")
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Skipf("mkfifo: %v", err)
	}
	outside := filepath.Join(root, "outside")
	if err := os.MkdirAll(outside, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(outside, "canary.jsonl"), []byte("CANARY-DO-NOT-READ"), 0o600); err != nil {
		t.Fatal(err)
	}
	dirLink := filepath.Join(root, "dirlink")
	if err := os.Symlink(outside, dirLink); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{link, fifo, filepath.Join(dirLink, "canary.jsonl")} {
		if got := readFileTail(p, 0, 1024); got != "" {
			t.Fatalf("readFileTail(%s) = %q, want empty", p, got)
		}
	}
	good := filepath.Join(root, "good.jsonl")
	if err := os.WriteFile(good, []byte("GOOD\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := readFileTail(good, 0, 1024); got != "GOOD\n" {
		t.Fatalf("readFileTail(good) = %q", got)
	}
	done := make(chan error, 1)
	go func() {
		_, _, err := openRegularPinned(fifo)
		done <- err
	}()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("openRegularPinned accepted a FIFO")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("openRegularPinned blocked on a FIFO")
	}
}

func TestSaveReportReplacesFIFOAndSymlinkWithoutBlocking(t *testing.T) {
	root := t.TempDir()
	fifo := filepath.Join(root, "report")
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Skipf("mkfifo: %v", err)
	}
	done := make(chan error, 1)
	go func() { done <- saveReport([]byte("report-body"), fifo) }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("saveReport on FIFO: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("saveReport blocked on a pre-planted FIFO")
	}
	if fi, err := os.Lstat(fifo); err != nil || !fi.Mode().IsRegular() {
		t.Fatalf("report is not a regular file after save: %v %v", fi, err)
	}
	if b, _ := os.ReadFile(fifo); string(b) != "report-body" {
		t.Fatalf("report body = %q", b)
	}
	victim := filepath.Join(root, "victim")
	if err := os.WriteFile(victim, []byte("KEEP"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(root, "report-link")
	if err := os.Symlink(victim, link); err != nil {
		t.Fatal(err)
	}
	if err := saveReport([]byte("new-report"), link); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(victim); string(b) != "KEEP" {
		t.Fatalf("symlinked report overwrote host victim: %q", b)
	}
	if fi, err := os.Lstat(link); err != nil || !fi.Mode().IsRegular() {
		t.Fatalf("symlink was not replaced by a regular report: %v %v", fi, err)
	}
}

func TestWrapIgnoresPlantedFIFOsInOut(t *testing.T) {
	mirror, base := wrapMirror(t)
	t.Setenv("GIT_AUTHOR_NAME", "a")
	t.Setenv("GIT_AUTHOR_EMAIL", "a@a")
	t.Setenv("GIT_COMMITTER_NAME", "a")
	t.Setenv("GIT_COMMITTER_EMAIL", "a@a")
	dir, out := t.TempDir(), t.TempDir()
	for _, name := range []string{ReportFile, HandoffFile + ".part", HandoffFile} {
		if err := syscall.Mkfifo(filepath.Join(out, name), 0o600); err != nil {
			t.Skipf("mkfifo: %v", err)
		}
	}
	var stderr bytes.Buffer
	done := make(chan int, 1)
	go func() {
		done <- Wrap(WrapOptions{Dir: dir, Out: out, Mirror: mirror, Base: base,
			Engine: []string{"/bin/sh", "-c", "exit 0"},
			Stdin:  strings.NewReader(""), Stdout: &bytes.Buffer{}, Stderr: &stderr})
	}()
	select {
	case code := <-done:
		if code != 0 {
			t.Fatalf("Wrap exit %d stderr %q", code, stderr.String())
		}
	case <-time.After(10 * time.Second):
		t.Fatal("Wrap blocked on a pre-planted FIFO in out")
	}
	for _, name := range []string{ReportFile, HandoffFile} {
		fi, err := os.Lstat(filepath.Join(out, name))
		if err != nil || !fi.Mode().IsRegular() {
			t.Fatalf("%s is not a regular file: %v %v", name, fi, err)
		}
	}
}
