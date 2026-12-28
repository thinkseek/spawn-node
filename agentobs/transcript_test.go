package agentobs

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

func usageLine(id string) string {
	return `{"type":"assistant","timestamp":"2026-11-04T05:46:12.345Z","message":{"id":"` + id + `","model":"m","usage":{"input_tokens":1}}}` + "\n"
}

// poll is Poll(drain) for the lines alone, failing t on an error.
func poll(t *testing.T, tl *SessionTailer, drain bool) []UsageLine {
	t.Helper()
	got, _, err := tl.Poll(drain)
	if err != nil {
		t.Fatalf("poll: %v", err)
	}
	return got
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

// While the engine runs (no drain), only complete lines are read; a
// partial last line waits for its '\n'; a line over MaxUsageLineBytes is
// skipped whole, never parsed in part.
func TestSessionTailerPartialAndOversizedLines(t *testing.T) {
	_, file, tl := tailerFixture(t)
	part := usageLine("msg_2")
	if err := os.WriteFile(file, []byte(usageLine("msg_1")+part[:20]), 0o600); err != nil {
		t.Fatal(err)
	}
	got, complete, err := tl.Poll(false)
	if err != nil || complete || len(got) != 1 || got[0].MessageID != "msg_1" {
		t.Fatalf("first poll %+v complete=%v err=%v", got, complete, err)
	}
	big := `{"x":"` + strings.Repeat("a", MaxUsageLineBytes+10) + `"}` + "\n"
	f, err := os.OpenFile(file, os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	f.WriteString(part[20:] + big + usageLine("msg_3"))
	f.Close()
	got, complete, err = tl.Poll(true)
	if err != nil || !complete || len(got) != 2 || got[0].MessageID != "msg_2" || got[1].MessageID != "msg_3" {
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
	type res struct {
		got      []UsageLine
		complete bool
		err      error
	}
	done := make(chan res, 1)
	go func() { g, c, e := tl.Poll(true); done <- res{g, c, e} }()
	select {
	case r := <-done:
		if len(r.got) != 0 || r.complete || r.err == nil {
			t.Fatalf("a FIFO yielded %+v (complete=%v err=%v)", r.got, r.complete, r.err)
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
	if got, complete, err := tl.Poll(true); len(got) != 0 || complete || err == nil {
		t.Fatalf("a symlinked transcript was read: %+v (complete=%v err=%v)", got, complete, err)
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
	if got, _, _ := tl.Poll(true); len(got) != 0 {
		t.Fatalf("a symlinked project directory was followed: %+v", got)
	}
	cfg, _, _ = tailerFixture(t)
	if got, complete, err := NewSessionTailer(cfg, "../../x", func(u UsageLine) string { return u.MessageID }).Poll(true); got != nil || complete || err == nil {
		t.Fatalf("a session id with a path: %+v (complete=%v err=%v)", got, complete, err)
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
	if got, complete, err := tl.Poll(true); len(got) != 0 || complete || err != nil || tl.offset > MaxPollBytes {
		t.Fatalf("one poll read past its budget (or claimed it complete=%v): offset %d, %+v %v", complete, tl.offset, got, err)
	}
	if got, complete, err := tl.Poll(true); len(got) != 1 || got[0].MessageID != "msg_end" || !complete || err != nil {
		t.Fatalf("the next poll: %+v complete=%v err=%v", got, complete, err)
	}
}

// P1-4: no transcript yet is complete (nothing to deliver); a drain reads
// a last line the engine left without its '\n' at the end of the file.
func TestSessionTailerCompleteness(t *testing.T) {
	cfg, file, tl := tailerFixture(t)
	if got, complete, err := tl.Poll(true); got != nil || !complete || err != nil {
		t.Fatalf("no transcript: %+v complete=%v err=%v", got, complete, err)
	}
	if got, complete, err := NewSessionTailer(filepath.Join(cfg, "none"), "s", nil).Poll(true); got != nil || !complete || err != nil {
		t.Fatalf("no config directory: %+v complete=%v err=%v", got, complete, err)
	}
	last := strings.TrimSuffix(usageLine("msg_last"), "\n")
	if err := os.WriteFile(file, []byte(usageLine("msg_1")+last), 0o600); err != nil {
		t.Fatal(err)
	}
	if got, complete, _ := tl.Poll(false); len(got) != 1 || complete {
		t.Fatalf("live poll: %+v complete=%v", got, complete)
	}
	got, complete, err := tl.Poll(true)
	if err != nil || !complete || len(got) != 1 || got[0].MessageID != "msg_last" {
		t.Fatalf("drain: %+v complete=%v err=%v", got, complete, err)
	}
	if fi, _ := os.Stat(file); tl.offset != fi.Size() {
		t.Fatalf("offset %d after the drain", tl.offset)
	}
}

// Review round 11 (P2-8): projects/ (or the config directory itself) being
// a FIFO never blocks a poll: the tailer answers ErrTranscript at once.
func TestSessionTailerProjectsFIFODoesNotBlock(t *testing.T) {
	for _, which := range []string{"projects", "config dir"} {
		t.Run(which, func(t *testing.T) {
			cfg := filepath.Join(t.TempDir(), "claude")
			fifo := cfg
			if which == "projects" {
				if err := os.Mkdir(cfg, 0o700); err != nil {
					t.Fatal(err)
				}
				fifo = filepath.Join(cfg, "projects")
			}
			if err := syscall.Mkfifo(fifo, 0o600); err != nil {
				t.Fatal(err)
			}
			tl := NewSessionTailer(cfg, "sess-1", func(u UsageLine) string { return u.MessageID })
			done := make(chan error, 1)
			go func() { _, _, err := tl.Poll(true); done <- err }()
			select {
			case err := <-done:
				if !errors.Is(err, ErrTranscript) {
					t.Fatalf("a FIFO %s: %v, want ErrTranscript", which, err)
				}
			case <-time.After(5 * time.Second):
				t.Fatalf("a FIFO %s blocked the poll", which)
			}
		})
	}
}

// Review round 12 (P2-4): every step of the transcript's path is opened
// without following a symlink: a config directory that is a symlink is
// refused (its tail is the node's to resolve first), and a transcript
// replaced by a symlink after it was found is never read through it.
func TestSessionTailerStepsNeverFollowSymlinks(t *testing.T) {
	host := filepath.Join(t.TempDir(), "host")
	if err := os.MkdirAll(filepath.Join(host, "projects", "p"), 0o700); err != nil {
		t.Fatal(err)
	}
	session := "0b4c3e5a-6f1d-4a3b-9c7e-2d5f8a1b0c9d"
	leak := filepath.Join(host, "projects", "p", session+".jsonl")
	if err := os.WriteFile(leak, []byte(usageLine("leak")), 0o600); err != nil {
		t.Fatal(err)
	}
	key := func(u UsageLine) string { return u.MessageID }
	link := filepath.Join(t.TempDir(), "claude")
	if err := os.Symlink(host, link); err != nil {
		t.Fatal(err)
	}
	if got, complete, err := NewSessionTailer(link, session, key).Poll(true); len(got) != 0 || complete || !errors.Is(err, ErrTranscript) {
		t.Fatalf("a symlinked config directory: %+v complete=%v err=%v", got, complete, err)
	}

	_, file, tl := tailerFixture(t)
	if err := os.WriteFile(file, []byte(usageLine("msg_1")), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := poll(t, tl, false); len(got) != 1 || got[0].MessageID != "msg_1" {
		t.Fatalf("first poll %+v", got)
	}
	if err := os.Remove(file); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(leak, file); err != nil {
		t.Fatal(err)
	}
	if got, complete, err := tl.Poll(true); len(got) != 0 || complete || !errors.Is(err, ErrTranscript) {
		t.Fatalf("a transcript swapped for a symlink: %+v complete=%v err=%v", got, complete, err)
	}
	// The project directory swapped for a symlink to the host's: refused too.
	cfg, file2, tl2 := tailerFixture(t)
	_ = os.WriteFile(file2, []byte(usageLine("msg_1")), 0o600)
	poll(t, tl2, false)
	if err := os.RemoveAll(filepath.Join(cfg, "projects", "p")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(host, "projects", "p"), filepath.Join(cfg, "projects", "p")); err != nil {
		t.Fatal(err)
	}
	if got, _, err := tl2.Poll(true); len(got) != 0 || !errors.Is(err, ErrTranscript) {
		t.Fatalf("a project directory swapped for a symlink: %+v err=%v", got, err)
	}
}

// Review round 13 (P2-3): a transcript replaced by another file (another
// inode) as long or longer is read from its start, not from the old
// offset; lines already seen are not counted twice.
func TestSessionTailerReplacedFileReadFromStart(t *testing.T) {
	_, file, tl := tailerFixture(t)
	if err := os.WriteFile(file, []byte(usageLine("msg_1")), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := poll(t, tl, false); len(got) != 1 {
		t.Fatalf("first poll %+v", got)
	}
	tmp := file + ".new"
	if err := os.WriteFile(tmp, []byte(usageLine("msg_2")+usageLine("msg_1")+usageLine("msg_3")), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(tmp, file); err != nil {
		t.Fatal(err)
	}
	got := poll(t, tl, false)
	if len(got) != 2 || got[0].MessageID != "msg_2" || got[1].MessageID != "msg_3" {
		t.Fatalf("after the replacement %+v", got)
	}
}

// Review round 13 (P2-3): the search for the transcript reads projects/ in
// batches and stops at the poll's deadline (not complete; the next poll
// searches again); with time left it finds the transcript among many.
func TestSessionTailerFindBounded(t *testing.T) {
	cfg, file, tl := tailerFixture(t)
	for i := 0; i < 3*findBatch; i++ {
		if err := os.Mkdir(filepath.Join(cfg, "projects", "d"+strconv.Itoa(i)), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(file, []byte(usageLine("msg_1")), 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := tl.openConfigDir()
	if err != nil {
		t.Fatal(err)
	}
	found, searched, err := tl.find(c, time.Now().Add(-time.Second))
	c.Close()
	if found || searched || err != nil {
		t.Fatalf("past the deadline: found=%v searched=%v err=%v", found, searched, err)
	}
	if got := poll(t, tl, true); len(got) != 1 || got[0].MessageID != "msg_1" {
		t.Fatalf("with time left: %+v", got)
	}
}

// Review round 14 (P2-3): a search the deadline cuts goes on where it
// stopped: with time for only a few entries per poll, polls make progress
// through a large projects/ and find the transcript, never starting over.
func TestSessionTailerFindResumesAcrossPolls(t *testing.T) {
	cfg, file, tl := tailerFixture(t)
	const dirs = 2*findBatch + 37
	for i := 0; i < dirs; i++ {
		if err := os.Mkdir(filepath.Join(cfg, "projects", "d"+strconv.Itoa(i)), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(file, []byte(usageLine("msg_1")), 0o600); err != nil {
		t.Fatal(err)
	}
	deadline := time.Unix(1_000_000, 0)
	ticks := 0
	findNow = func() time.Time { // 4 looks per poll, then past the deadline
		ticks++
		if ticks%5 == 0 {
			return deadline.Add(time.Second)
		}
		return deadline
	}
	t.Cleanup(func() { findNow = time.Now; tl.Close() })
	c, err := tl.openConfigDir()
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	polls := 0
	for ; polls < 400; polls++ {
		found, searched, err := tl.find(c, deadline)
		if err != nil {
			t.Fatal(err)
		}
		if found {
			break
		}
		if searched {
			t.Fatalf("searched to the end without finding it (poll %d)", polls)
		}
	}
	// dirs+1 entries at about 4 per poll (plus one batch read per batch).
	if tl.project != "p" || polls > (dirs+1)/3+8 {
		t.Fatalf("found %q after %d polls", tl.project, polls)
	}
	if tl.scan != nil || tl.pending != nil {
		t.Fatal("the search was not let go once found")
	}
}

// Review round 14 (P2-5): fallback discovery reads every batch of a
// scratch tmp directory, not only the first findBatch entries.
func TestSessionTailerFallbackReadsPastFirstBatch(t *testing.T) {
	base := t.TempDir()
	missingPrimary := filepath.Join(base, "home", ".claude")
	tmpDir := filepath.Join(base, "scratch", "tmp")
	if err := os.MkdirAll(tmpDir, 0o700); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 3*findBatch+7; i++ {
		if err := os.Mkdir(filepath.Join(tmpDir, "d"+strconv.Itoa(i)), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	name := ".claude-seed-cfg-target"
	projDir := filepath.Join(tmpDir, name, "projects", "-ws")
	if err := os.MkdirAll(projDir, 0o700); err != nil {
		t.Fatal(err)
	}
	sess := "sess-fallback-batch"
	line := `{"type":"assistant","timestamp":"2026-12-20T04:00:00Z","message":{"id":"msg_fb","model":"m","usage":{"input_tokens":10,"output_tokens":2}}}` + "\n"
	if err := os.WriteFile(filepath.Join(projDir, sess+".jsonl"), []byte(line), 0o600); err != nil {
		t.Fatal(err)
	}
	placed := false
	for attempt := 0; attempt < 64; attempt++ {
		f, err := os.Open(tmpDir)
		if err != nil {
			t.Fatal(err)
		}
		ents, _ := f.ReadDir(findBatch)
		f.Close()
		inFirst := false
		for _, e := range ents {
			if e.Name() == name {
				inFirst = true
				break
			}
		}
		if !inFirst {
			placed = true
			break
		}
		next := ".claude-seed-cfg-target-" + strconv.Itoa(attempt)
		if err := os.Rename(filepath.Join(tmpDir, name), filepath.Join(tmpDir, next)); err != nil {
			t.Fatal(err)
		}
		name = next
	}
	if !placed {
		t.Fatal("setup: could not place seed dir beyond the first batch")
	}
	tailer := NewSessionTailer(missingPrimary, sess, func(u UsageLine) string { return u.MessageID })
	tailer.SetFallbackDirs(filepath.Join(base, "home", ".claude-cfg"), tmpDir)
	got, complete, err := tailer.Poll(true)
	if err != nil || !complete || len(got) != 1 || got[0].MessageID != "msg_fb" {
		t.Fatalf("fallback past first batch: got=%+v complete=%v err=%v", got, complete, err)
	}
}

// pauseAfterLooks makes polls look at n entries (one deadline check before
// the batch read, one per entry) and then stop, as if out of time.
func pauseAfterLooks(t *testing.T, n int) {
	t.Helper()
	ticks := 0
	findNow = func() time.Time {
		ticks++
		if ticks > n+1 {
			return time.Now().Add(time.Hour)
		}
		return time.Time{}
	}
	t.Cleanup(func() { findNow = time.Now })
}

// Review round 15 (P2-2): a live poll that passed projA before the
// transcript appeared in it, and stopped there, leaves its search under
// way; once the engine exits, ResetScan and the drain find the transcript.
func TestSessionTailerDrainAfterResetScanFindsLateTranscript(t *testing.T) {
	cfg := t.TempDir()
	session := "0b4c3e5a-6f1d-4a3b-9c7e-2d5f8a1b0c9d"
	const fillers = 9
	for i := 0; i < fillers; i++ {
		if err := os.MkdirAll(filepath.Join(cfg, "projects", "d"+strconv.Itoa(i)), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	projA := filepath.Join(cfg, "projects", "projA")
	if err := os.Mkdir(projA, 0o700); err != nil {
		t.Fatal(err)
	}
	tl := NewSessionTailer(cfg, session, func(u UsageLine) string { return u.MessageID })
	t.Cleanup(tl.Close)
	pauseAfterLooks(t, fillers+1) // every entry, projA too, looked at
	got, complete, err := tl.Poll(false)
	if err != nil || complete || len(got) != 0 || tl.scan == nil || len(tl.pending) != 0 {
		t.Fatalf("live poll: got=%v complete=%v err=%v scan=%v pending=%d", got, complete, err, tl.scan != nil, len(tl.pending))
	}
	if err := os.WriteFile(filepath.Join(projA, session+".jsonl"), []byte(usageLine("msg_late")), 0o600); err != nil {
		t.Fatal(err)
	}
	findNow = time.Now
	tl.ResetScan()
	if tl.scan != nil || tl.pending != nil {
		t.Fatal("ResetScan kept the search")
	}
	got, complete, err = tl.Poll(true)
	if err != nil || !complete || len(got) != 1 || got[0].MessageID != "msg_late" {
		t.Fatalf("drain: got=%+v complete=%v err=%v", got, complete, err)
	}
}

// Review round 15 (P2-2): when the config directory cannot be opened, a
// search under way is let go (its directory is no longer reachable as
// configured).
func TestSessionTailerConfigDirGoneLetsSearchGo(t *testing.T) {
	cfg := t.TempDir()
	if err := os.MkdirAll(filepath.Join(cfg, "projects", "a"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(cfg, "projects", "b"), 0o700); err != nil {
		t.Fatal(err)
	}
	tl := NewSessionTailer(cfg, "0b4c3e5a-6f1d-4a3b-9c7e-2d5f8a1b0c9d", func(u UsageLine) string { return u.MessageID })
	t.Cleanup(tl.Close)
	pauseAfterLooks(t, 1)
	if _, complete, err := tl.Poll(false); err != nil || complete || tl.scan == nil {
		t.Fatalf("live poll: complete=%v err=%v scan=%v", complete, err, tl.scan != nil)
	}
	if err := os.Rename(cfg, cfg+".gone"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Rename(cfg+".gone", cfg) })
	tl.Poll(false)
	if tl.scan != nil || tl.pending != nil {
		t.Fatal("search kept after the config directory went away")
	}
}

// Review round 28 (P2-2): a poll returns at most MaxPollLines usage lines;
// 1,200 lines (with non-usage lines among them) come back across several
// polls, each once, in order, with complete only once all are read.
func TestSessionTailerPollLineBound(t *testing.T) {
	for _, drain := range []bool{false, true} {
		_, file, tl := tailerFixture(t)
		var b strings.Builder
		for i := range 1200 {
			b.WriteString(usageLine("msg_" + strconv.Itoa(i)))
			if i%7 == 0 {
				b.WriteString(`{"type":"user","message":{"content":"x"}}` + "\n")
			}
		}
		if err := os.WriteFile(file, []byte(b.String()), 0o600); err != nil {
			t.Fatal(err)
		}
		var ids []string
		for polls := 0; ; polls++ {
			if polls > 20 {
				t.Fatalf("drain %v: no end after %d polls (%d lines)", drain, polls, len(ids))
			}
			got, complete, err := tl.Poll(drain)
			if err != nil || len(got) > MaxPollLines {
				t.Fatalf("drain %v: %d lines, %v", drain, len(got), err)
			}
			for _, u := range got {
				ids = append(ids, u.MessageID)
			}
			if complete {
				break
			}
			if len(got) == 0 {
				t.Fatalf("drain %v: an incomplete poll with nothing", drain)
			}
		}
		if len(ids) != 1200 {
			t.Fatalf("drain %v: %d lines", drain, len(ids))
		}
		for i, id := range ids {
			if id != "msg_"+strconv.Itoa(i) {
				t.Fatalf("drain %v: line %d is %s", drain, i, id)
			}
		}
	}
}

// Review round 30 (P2-3): PollLimit returns at most its limit (clamped to
// [1, MaxPollLines]) and resumes right after the last line returned: 600
// usage lines read 7 at a time, 0 (as 1) at a time and 10,000 (as
// MaxPollLines) at a time all come back once each, in order.
func TestSessionTailerPollLimit(t *testing.T) {
	for _, limit := range []int{7, 0, -5, 10_000} {
		_, file, tl := tailerFixture(t)
		var b strings.Builder
		for i := range 600 {
			b.WriteString(usageLine("msg_" + strconv.Itoa(i)))
			if i%5 == 0 {
				b.WriteString(`{"type":"user","message":{"content":"x"}}` + "\n")
			}
		}
		if err := os.WriteFile(file, []byte(b.String()), 0o600); err != nil {
			t.Fatal(err)
		}
		want := min(max(limit, 1), MaxPollLines)
		var ids []string
		for polls := 0; ; polls++ {
			if polls > 700 {
				t.Fatalf("limit %d: no end after %d polls", limit, polls)
			}
			got, complete, err := tl.PollLimit(false, limit)
			if err != nil || len(got) > want {
				t.Fatalf("limit %d: %d lines, %v", limit, len(got), err)
			}
			if !complete && len(got) != want {
				t.Fatalf("limit %d: an incomplete poll of %d lines", limit, len(got))
			}
			for _, u := range got {
				ids = append(ids, u.MessageID)
			}
			if complete {
				break
			}
		}
		if len(ids) != 600 {
			t.Fatalf("limit %d: %d lines", limit, len(ids))
		}
		for i, id := range ids {
			if id != "msg_"+strconv.Itoa(i) {
				t.Fatalf("limit %d: line %d is %s", limit, i, id)
			}
		}
	}
}

func TestSessionTailerSubProfileDiscoveryAndSafety(t *testing.T) {
	session := "ef43e8ec-5a4d-4e3e-9259-78b104b31f8b"
	key := func(u UsageLine) string { return u.MessageID }

	t.Run("discovers sub-profile with and without direct projects", func(t *testing.T) {
		for _, withDirectProjects := range []bool{false, true} {
			cfg := t.TempDir()
			if withDirectProjects {
				if err := os.MkdirAll(filepath.Join(cfg, "projects", "other"), 0o700); err != nil {
					t.Fatal(err)
				}
			}
			subProj := filepath.Join(cfg, "seed-home", "projects", "ws")
			if err := os.MkdirAll(subProj, 0o700); err != nil {
				t.Fatal(err)
			}
			file := filepath.Join(subProj, session+".jsonl")
			if err := os.WriteFile(file, []byte(usageLine("msg_sub_1")), 0o600); err != nil {
				t.Fatal(err)
			}
			tl := NewSessionTailer(cfg, session, key)
			t.Cleanup(tl.Close)
			got, complete, err := tl.Poll(false)
			if err != nil || !complete || len(got) != 1 || got[0].MessageID != "msg_sub_1" {
				t.Fatalf("withDirect=%v first poll: got=%+v complete=%v err=%v", withDirectProjects, got, complete, err)
			}
			if tl.Path() != file {
				t.Fatalf("Path = %q, want %q", tl.Path(), file)
			}
			off := tl.Offset()
			f, err := os.OpenFile(file, os.O_APPEND|os.O_WRONLY, 0)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := f.WriteString(usageLine("msg_sub_2")); err != nil {
				f.Close()
				t.Fatal(err)
			}
			f.Close()

			// Fresh tailer seeking from saved offset (hot-reload adoption) also finds sub-profile.
			resumed := NewSessionTailer(cfg, session, key)
			t.Cleanup(resumed.Close)
			resumed.SeekOffset(off)
			got2, complete2, err2 := resumed.Poll(true)
			if err2 != nil || !complete2 || len(got2) != 1 || got2[0].MessageID != "msg_sub_2" {
				t.Fatalf("resumed poll: got=%+v complete=%v err=%v", got2, complete2, err2)
			}
		}
	})

	t.Run("prefers direct projects over sub-profile", func(t *testing.T) {
		cfg := t.TempDir()
		direct := filepath.Join(cfg, "projects", "p", session+".jsonl")
		sub := filepath.Join(cfg, "seed-home", "projects", "p", session+".jsonl")
		for p, id := range map[string]string{direct: "msg_direct", sub: "msg_sub"} {
			if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(p, []byte(usageLine(id)), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		tl := NewSessionTailer(cfg, session, key)
		t.Cleanup(tl.Close)
		got := poll(t, tl, true)
		if len(got) != 1 || got[0].MessageID != "msg_direct" || tl.Path() != direct {
			t.Fatalf("got=%+v path=%q, want direct %q", got, tl.Path(), direct)
		}
	})

	t.Run("skips symlinked sub-profile and symlinked sub-profile projects", func(t *testing.T) {
		outside := t.TempDir()
		if err := os.MkdirAll(filepath.Join(outside, "projects", "p"), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(outside, "projects", "p", session+".jsonl"), []byte(usageLine("leak")), 0o600); err != nil {
			t.Fatal(err)
		}
		cfg := t.TempDir()
		// Sibling symlinked profile dir + symlinked projects under a real subdir + hidden .dot dir.
		if err := os.Symlink(outside, filepath.Join(cfg, "aaa-sym-profile")); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(filepath.Join(cfg, "bbb-real-with-sym"), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(filepath.Join(outside, "projects"), filepath.Join(cfg, "bbb-real-with-sym", "projects")); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(filepath.Join(cfg, ".hidden", "projects", "p"), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(cfg, ".hidden", "projects", "p", session+".jsonl"), []byte(usageLine("hidden_leak")), 0o600); err != nil {
			t.Fatal(err)
		}

		tl := NewSessionTailer(cfg, session, key)
		t.Cleanup(tl.Close)
		got, complete, err := tl.Poll(true)
		if err != nil || !complete || len(got) != 0 {
			t.Fatalf("symlink/hidden sub-profiles should be skipped cleanly: got=%+v complete=%v err=%v", got, complete, err)
		}

		// Valid sub-profile after skipped ones is still discovered.
		valid := filepath.Join(cfg, "seed-home", "projects", "ws", session+".jsonl")
		if err := os.MkdirAll(filepath.Dir(valid), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(valid, []byte(usageLine("msg_ok")), 0o600); err != nil {
			t.Fatal(err)
		}
		tl.ResetScan()
		got = poll(t, tl, true)
		if len(got) != 1 || got[0].MessageID != "msg_ok" {
			t.Fatalf("after reset scan: got=%+v", got)
		}
	})
}
