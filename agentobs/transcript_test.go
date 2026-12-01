package agentobs

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

func usageLine(id string) string {
	return `{"type":"assistant","timestamp":"2026-11-04T05:46:12.345Z","message":{"id":"` + id + `","model":"m","usage":{"input_tokens":1}}}` + "\n"
}

func tailerFixture(t *testing.T) (cfg, file string, tl *SessionTailer) {
	t.Helper()
	cfg = t.TempDir()
	session := "0b4c3e5a-6f1d-4a3b-9c7e-2d5f8a1b0c9d"
	dir := filepath.Join(cfg, "projects", "p")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	file = filepath.Join(dir, session+".jsonl")
	key := func(u UsageLine) string { return u.MessageID }
	return cfg, file, NewSessionTailer(cfg, session, key)
}

// Only complete lines are read; a partial last line waits for its '\n';
// a line over MaxUsageLineBytes is skipped whole, never parsed in part.
func TestSessionTailerPartialAndOversizedLines(t *testing.T) {
	_, file, tl := tailerFixture(t)
	part := usageLine("msg_2")
	if err := os.WriteFile(file, []byte(usageLine("msg_1")+part[:20]), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := tl.Poll(true); len(got) != 1 || got[0].MessageID != "msg_1" {
		t.Fatalf("first poll %+v", got)
	}
	big := `{"x":"` + strings.Repeat("a", MaxUsageLineBytes+10) + `"}` + "\n"
	f, err := os.OpenFile(file, os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	f.WriteString(part[20:] + big + usageLine("msg_3"))
	f.Close()
	got := tl.Poll(true)
	if len(got) != 2 || got[0].MessageID != "msg_2" || got[1].MessageID != "msg_3" {
		t.Fatalf("after the oversized line: %+v", got)
	}
}

// H5 (round 3): an engine-controlled transcript that is a FIFO never blocks
// a poll; a symlink (the file, or a project directory) out of the config
// directory is never followed; a session id with a path in it is no file.
func TestSessionTailerRefusesFIFOAndSymlinks(t *testing.T) {
	_, file, tl := tailerFixture(t)
	if err := syscall.Mkfifo(file, 0o600); err != nil {
		t.Skipf("mkfifo: %v", err)
	}
	done := make(chan []UsageLine, 1)
	go func() { done <- tl.Poll(true) }()
	select {
	case got := <-done:
		if len(got) != 0 {
			t.Fatalf("a FIFO yielded %+v", got)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("a FIFO transcript blocked the poll")
	}

	host := filepath.Join(t.TempDir(), "host.jsonl")
	if err := os.WriteFile(host, []byte(usageLine("leak")), 0o600); err != nil {
		t.Fatal(err)
	}
	_, file, tl = tailerFixture(t)
	if err := os.Symlink(host, file); err != nil {
		t.Fatal(err)
	}
	if got := tl.Poll(true); len(got) != 0 {
		t.Fatalf("a symlinked transcript was read: %+v", got)
	}
	cfg, file, tl := tailerFixture(t)
	if err := os.RemoveAll(filepath.Dir(file)); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Dir(host), filepath.Join(cfg, "projects", "p")); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(host, filepath.Join(filepath.Dir(host), filepath.Base(file))); err != nil {
		t.Fatal(err)
	}
	if got := tl.Poll(true); len(got) != 0 {
		t.Fatalf("a symlinked project directory was followed: %+v", got)
	}
	cfg, _, _ = tailerFixture(t)
	if got := NewSessionTailer(cfg, "../../x", func(u UsageLine) string { return u.MessageID }).Poll(true); got != nil {
		t.Fatalf("a session id with a path: %+v", got)
	}
}

// One poll reads at most MaxPollBytes; the next goes on where it stopped.
func TestSessionTailerPollBudget(t *testing.T) {
	_, file, tl := tailerFixture(t)
	var b bytes.Buffer
	filler := `{"type":"user","pad":"` + strings.Repeat("p", 1<<20) + `"}` + "\n"
	for b.Len() < MaxPollBytes+(2<<20) {
		b.WriteString(filler)
	}
	b.WriteString(usageLine("msg_end"))
	if err := os.WriteFile(file, b.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := tl.Poll(true); len(got) != 0 || tl.offset > MaxPollBytes {
		t.Fatalf("one poll read past its budget: offset %d, %+v", tl.offset, got)
	}
	if got := tl.Poll(true); len(got) != 1 || got[0].MessageID != "msg_end" {
		t.Fatalf("the next poll: %+v", got)
	}
}
