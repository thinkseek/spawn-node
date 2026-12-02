package agentobs

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/thinkseek/spawn-node/proto"
)

// The vectors of spawn-core `ingest::tests::
// an_assistant_messages_usage_is_one_event_per_message_and_usage`, verbatim.
func TestClaudeUsageMatchesSpawnCore(t *testing.T) {
	line := func(block string, output int) string {
		return `{"type":"assistant","uuid":"` + block + `","timestamp":"2026-11-04T05:46:12.345Z","message":{"id":"msg_1","model":"claude-opus-5-5","content":[{"type":"text","text":"` + block + `"}],"usage":{"input_tokens":10,"cache_creation_input_tokens":20,"cache_read_input_tokens":30,"output_tokens":` + itoa(output) + `}}}`
	}
	first, ok := ClaudeUsage(line("a", 5))
	want := UsageLine{ModelUsage: proto.ModelUsage{MessageID: "msg_1", Model: "claude-opus-5-5", InputTokens: 10, OutputTokens: 5, CacheWriteTokens: 20, CacheReadTokens: 30}, AtMs: 1_793_771_172_345}
	if !ok || first != want {
		t.Fatalf("first = %+v %v", first, ok)
	}
	second, _ := ClaudeUsage(line("b", 5))
	grown, _ := ClaudeUsage(line("c", 9))
	if UsageKey("boot1234x", "t7", first.ModelUsage) != UsageKey("boot1234x", "t7", second.ModelUsage) {
		t.Fatal("a repeated content block keys differently")
	}
	if UsageKey("boot1234x", "t7", first.ModelUsage) == UsageKey("boot1234x", "t7", grown.ModelUsage) {
		t.Fatal("a grown usage keys the same")
	}
	for _, other := range []string{
		`{"type":"assistant","timestamp":"2026-11-04T05:46:12Z","message":{"id":"m","content":[]}}`,
		`{"type":"assistant","timestamp":"2026-11-04T05:46:12Z","message":{"usage":{"input_tokens":1}}}`,
		`{"type":"assistant","message":{"id":"m","usage":{"input_tokens":1}}}`,
		`{"type":"assistant","timestamp":"2026-11-04T05:46:12Z","message":{"id":"m","model":"<synthetic>","usage":{"input_tokens":0,"output_tokens":0}}}`,
		`{"type":"user","timestamp":"2026-11-04T05:46:12Z","message":{"id":"m","usage":{"input_tokens":1}}}`,
		"not json \"usage\"",
	} {
		if u, ok := ClaudeUsage(other); ok {
			t.Errorf("%s: %+v", other, u)
		}
	}
	unnamed, ok := ClaudeUsage(`{"type":"assistant","timestamp":"2026-11-04T05:46:12Z","message":{"id":"m","usage":{"output_tokens":3}}}`)
	if !ok || unnamed.Model != "unknown" {
		t.Fatalf("unnamed: %+v %v", unnamed, ok)
	}
}

// spawn-core `utc_times_parse_to_epoch_milliseconds` and `utc_ms_is_total`.
func TestUTCMsMatchesSpawnCore(t *testing.T) {
	for in, want := range map[string]int64{
		"1970-01-01T00:00:00.000Z":      0,
		"2000-03-01T00:00:01.5Z":        951_868_801_500,
		"2026-11-04T05:46:12.345Z":      1_793_771_172_345,
		"2026-11-04T13:46:12.345+08:00": 1_793_771_172_345,
		"2026-11-04T00:46:12.345-05:00": 1_793_771_172_345,
		"2026-11-04T05:46:12.345+00:00": 1_793_771_172_345,
	} {
		if got, ok := UTCMs(in); !ok || got != want {
			t.Errorf("%s = %d %v, want %d", in, got, ok, want)
		}
	}
	for _, bad := range []string{
		"2026-11-04 05:46:12",
		"99999999999999999-11-04T05:46:12.000Z",
		"2026-11-04T99999999999999999:46:12.000Z",
		"2026-11-04T05:99999999999999999:12.000Z",
		"2026-11-04T05:46:99999999999999999.000Z",
		"-99999999999999999-11-04T05:46:12.000Z",
		"10000-01-01T00:00:00.000Z",
		"0-01-01T00:00:00.000Z",
		"2026-11-04T24:00:00.000Z",
		"2026-11-04T05:60:00.000Z",
		"2026-11-04T05:46:12.000+99999999999999999:00",
		"2026-11-04T05:46:12.000+24:00",
	} {
		if got, ok := UTCMs(bad); ok {
			t.Errorf("%s parsed as %d", bad, got)
		}
	}
	pieces := []string{"9", "99999999999999999999", "-", "T", ":", ".", "Z", "+", "0"}
	for _, a := range pieces {
		for _, b := range pieces {
			for _, c := range pieces {
				UTCMs(a + b + c) // total: never a panic
			}
		}
	}
}

// The usage parity fixture: a sample transcript tailed whole gives exactly
// what `claude_usage` gives per line (Rust cross-check: run claude_usage on
// testdata/claude-session.jsonl on N252), each line's event carrying
// exactly the six metadata members spawn-core's `Usage` reads.
func TestSessionTailerParity(t *testing.T) {
	cfg := t.TempDir()
	session := "0b4c3e5a-6f1d-4a3b-9c7e-2d5f8a1b0c9d"
	dir := filepath.Join(cfg, "projects", "-l0-ws")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	src, err := os.ReadFile("testdata/claude-session.jsonl")
	if err != nil {
		t.Fatal(err)
	}
	half := len(src) / 2
	f := filepath.Join(dir, session+".jsonl")
	if err := os.WriteFile(f, src[:half], 0o600); err != nil {
		t.Fatal(err)
	}
	key := func(u UsageLine) string { return UsageKey("b00tb00t", "a-job", u.ModelUsage) }
	tl := NewSessionTailer(cfg, session, key)
	got, _, err := tl.Poll(false)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(f, src, 0o600); err != nil {
		t.Fatal(err)
	}
	rest, complete, err := tl.Poll(true)
	if err != nil || !complete {
		t.Fatalf("drain: complete=%v err=%v", complete, err)
	}
	got = append(got, rest...)
	want := []UsageLine{
		{proto.ModelUsage{MessageID: "msg_1", Model: "claude-opus-5-5", InputTokens: 10, OutputTokens: 5, CacheWriteTokens: 20, CacheReadTokens: 30}, 1_793_771_172_345},
		{proto.ModelUsage{MessageID: "msg_1", Model: "claude-opus-5-5", InputTokens: 10, OutputTokens: 9, CacheWriteTokens: 20, CacheReadTokens: 30}, 1_793_771_173_000},
		{proto.ModelUsage{MessageID: "msg_2", Model: "model_api/seed-serving-dev-test-20261128", InputTokens: 1200, OutputTokens: 340, CacheWriteTokens: 5000, CacheReadTokens: 80000}, 1_793_771_180_500},
		{proto.ModelUsage{MessageID: "msg_4", Model: "unknown", OutputTokens: 3}, 1_793_771_182_000},
		{proto.ModelUsage{MessageID: "msg_6", Model: "unknown", CacheReadTokens: 4}, 1_793_771_183_000},
	}
	if len(got) != len(want) {
		t.Fatalf("got %d entries %+v, want %d", len(got), got, len(want))
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("entry %d = %+v, want %+v", i, got[i], want[i])
		}
	}
	if again, _, _ := tl.Poll(true); again != nil {
		t.Fatal("a re-poll yielded again")
	}
	// Each one is an entry spawn-core's `usage_of` reads back unchanged.
	var push proto.AgentEventsPush
	push.V, push.CellID, push.Terminal, push.Fidelity = 1, "c0", "a-job", UsageFidelity
	for _, u := range got {
		ev, err := BuildUsageEvent("b00tb00t", "a-job", "claude", session, u)
		if err != nil {
			t.Fatal(err)
		}
		var meta map[string]json.RawMessage
		if err := json.Unmarshal(ev.Kind.Detail.Metadata, &meta); err != nil || len(meta) != 6 {
			t.Fatalf("metadata %s", ev.Kind.Detail.Metadata)
		}
		if want := "n:b00tb00t:a-job:usage:" + u.MessageID + ":"; ev.SourceEventID[:len(want)] != want || len(ev.SourceEventID) != len(want)+12 {
			t.Fatalf("key %q", ev.SourceEventID)
		}
		push.Events = append(push.Events, ev)
	}
	push.LatestKey = push.Events[len(push.Events)-1].SourceEventID
	raw, err := json.Marshal(push)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := proto.ParseAgentEventsPush(raw)
	if err != nil {
		t.Fatalf("push does not parse: %v\n%s", err, raw)
	}
	back, err := proto.UsageOf(parsed)
	if err != nil || len(back) != len(want) {
		t.Fatalf("UsageOf: %v %d", err, len(back))
	}
	for i := range want {
		if back[i].ModelUsage != want[i].ModelUsage || back[i].AtMs != want[i].AtMs {
			t.Errorf("UsageOf[%d] = %+v", i, back[i])
		}
	}
}

func itoa(n int) string { b, _ := json.Marshal(n); return string(b) }

// M1 (round 3): usage evicted at the queue cap is lost, counted per
// terminal for good (an empty queue is not delivered usage); other events
// evicted are not usage.
func TestPusherCountsEvictedUsage(t *testing.T) {
	p, err := NewPusher(PusherConfig{MaxQueuePerTerminal: 1, Logf: func(string, ...any) {}})
	if err != nil {
		t.Fatal(err)
	}
	for i, id := range []string{"msg_1", "msg_2", "msg_3"} {
		u := UsageLine{proto.ModelUsage{MessageID: id, Model: "m", InputTokens: uint64(i + 1)}, 1_793_771_172_345}
		ev, err := BuildUsageEvent("b00tb00t", "t1", "claude", "s", u)
		if err != nil {
			t.Fatal(err)
		}
		if err := p.Enqueue("t1", UsageFidelity, ev.SourceEventID, ev); err != nil {
			t.Fatal(err)
		}
	}
	if p.Pending("t1") != 1 || p.UsageLost("t1") != 2 || p.UsageLost("t2") != 0 {
		t.Fatalf("pending %d, lost %d", p.Pending("t1"), p.UsageLost("t1"))
	}
}

// Review round 30 (P2-3): an overflowing queue evicts its oldest
// screen_only events before any usage: usage is what a job's result waits
// on. Only when nothing else is left does usage go (and count as lost).
// The kept items stay in id order (trimUpToLocked relies on it).
func TestPusherEvictsScreenBeforeUsage(t *testing.T) {
	p, err := NewPusher(PusherConfig{MaxQueuePerTerminal: 4, Logf: func(string, ...any) {}})
	if err != nil {
		t.Fatal(err)
	}
	usage := func(id string) {
		t.Helper()
		ev, err := BuildUsageEvent("b00tb00t", "t1", "claude", "s",
			UsageLine{proto.ModelUsage{MessageID: id, Model: "m", InputTokens: 1}, 1_793_771_172_345})
		if err != nil {
			t.Fatal(err)
		}
		if err := p.Enqueue("t1", UsageFidelity, ev.SourceEventID, ev); err != nil {
			t.Fatal(err)
		}
	}
	screen := func(k string) {
		t.Helper()
		ev := proto.AgentEventEntry{SourceEventID: k}
		if err := p.Enqueue("t1", "screen_only", k, ev); err != nil {
			t.Fatal(err)
		}
	}
	kinds := func() string {
		p.mu.Lock()
		defer p.mu.Unlock()
		var b strings.Builder
		last := uint64(0)
		for _, it := range p.queues["t1"].items {
			if it.id <= last {
				t.Fatalf("ids out of order: %d after %d", it.id, last)
			}
			last = it.id
			if it.fidelity == UsageFidelity {
				b.WriteString("u")
			} else {
				b.WriteString(it.entry.SourceEventID)
			}
		}
		return b.String()
	}
	usage("msg_1")
	screen("a")
	usage("msg_2")
	screen("b")
	screen("c") // over by one: "a" goes, not msg_1
	if got := kinds(); got != "uubc" || p.UsageLost("t1") != 0 {
		t.Fatalf("queue %q, lost %d", got, p.UsageLost("t1"))
	}
	usage("msg_3")
	usage("msg_4") // over by two: "b" and "c"
	if got := kinds(); got != "uuuu" || p.UsageLost("t1") != 0 {
		t.Fatalf("queue %q, lost %d", got, p.UsageLost("t1"))
	}
	screen("d")
	usage("msg_5") // no screen left but the newest: "d" goes, then msg_1
	if got := kinds(); got != "uuuu" || p.UsageLost("t1") != 1 {
		t.Fatalf("queue %q, lost %d", got, p.UsageLost("t1"))
	}
	if p.DroppedCount() != 5 {
		t.Fatalf("dropped %d", p.DroppedCount())
	}
}

// Review round 31 (P2-3, P2-4): TryEnqueueUsage queues while the queue
// holds fewer than its cap of usage events (screen events evicted to make
// room), and refuses (false, nothing evicted, nothing lost) once it holds
// that many; PendingUsage counts usage only.
func TestTryEnqueueUsageNeverEvictsUsage(t *testing.T) {
	p, err := NewPusher(PusherConfig{MaxQueuePerTerminal: 2, Logf: func(string, ...any) {}})
	if err != nil {
		t.Fatal(err)
	}
	usage := func(id string) (bool, error) {
		ev, err := BuildUsageEvent("b00tb00t", "t1", "claude", "s",
			UsageLine{proto.ModelUsage{MessageID: id, Model: "m", InputTokens: 1}, 1_793_771_172_345})
		if err != nil {
			t.Fatal(err)
		}
		_, ok, err := p.TryEnqueueUsage("t1", ev.SourceEventID, ev)
		return ok, err
	}
	for _, k := range []string{"a", "b"} {
		if err := p.Enqueue("t1", "screen_only", k, proto.AgentEventEntry{SourceEventID: k}); err != nil {
			t.Fatal(err)
		}
	}
	if p.PendingUsage("t1") != 0 || p.Pending("t1") != 2 {
		t.Fatalf("usage %d of %d", p.PendingUsage("t1"), p.Pending("t1"))
	}
	for _, id := range []string{"msg_1", "msg_2"} {
		if ok, err := usage(id); !ok || err != nil {
			t.Fatalf("%s: %v %v", id, ok, err)
		}
	}
	if ok, err := usage("msg_3"); ok || err != nil {
		t.Fatalf("msg_3 queued over the cap: %v %v", ok, err)
	}
	if p.PendingUsage("t1") != 2 || p.Pending("t1") != 2 || p.UsageLost("t1") != 0 || p.DroppedCount() != 2 {
		t.Fatalf("usage %d of %d, lost %d, dropped %d", p.PendingUsage("t1"), p.Pending("t1"), p.UsageLost("t1"), p.DroppedCount())
	}
}
