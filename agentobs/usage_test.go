package agentobs_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/thinkseek/spawn-node/agentobs"
	"github.com/thinkseek/spawn-node/proto"
)

// Claude Code session transcript lines, shaped as the engine writes them:
// one line per content block of an assistant message, all with the
// message's id (a later block may carry the fuller output count).
const (
	claudeUserTurn   = `{"parentUuid":null,"isSidechain":false,"cwd":"/w","sessionId":"nat-1","version":"2.1.0","type":"user","message":{"role":"user","content":"fix the failing test"},"uuid":"u1","timestamp":"2025-11-29T07:06:39.500Z"}`
	claudeMsg1Think  = `{"parentUuid":"u1","isSidechain":false,"cwd":"/w","sessionId":"nat-1","version":"2.1.0","type":"assistant","message":{"id":"msg_01","type":"message","role":"assistant","model":"claude-opus-5-5","content":[{"type":"thinking","thinking":"look at the test"}],"stop_reason":null,"usage":{"input_tokens":1200,"cache_creation_input_tokens":5000,"cache_read_input_tokens":80000,"output_tokens":12,"service_tier":"standard"}},"requestId":"req_01","uuid":"a1","timestamp":"2025-11-29T07:06:40.000Z"}`
	claudeMsg1Tool   = `{"parentUuid":"a1","isSidechain":false,"cwd":"/w","sessionId":"nat-1","version":"2.1.0","type":"assistant","message":{"id":"msg_01","type":"message","role":"assistant","model":"claude-opus-5-5","content":[{"type":"tool_use","id":"toolu_1","name":"Bash","input":{"command":"cargo test"}}],"stop_reason":"tool_use","usage":{"input_tokens":1200,"cache_creation_input_tokens":5000,"cache_read_input_tokens":80000,"output_tokens":340,"service_tier":"standard"}},"requestId":"req_01","uuid":"a2","timestamp":"2025-11-29T07:06:40.000Z"}`
	claudeToolResult = `{"parentUuid":"a2","isSidechain":false,"cwd":"/w","sessionId":"nat-1","version":"2.1.0","type":"user","message":{"role":"user","content":[{"tool_use_id":"toolu_1","type":"tool_result","content":"test result: ok"}]},"uuid":"u2","timestamp":"2025-11-29T07:06:45.000Z"}`
	claudeMsg2       = `{"parentUuid":"u2","isSidechain":false,"cwd":"/w","sessionId":"nat-1","version":"2.1.0","type":"assistant","message":{"id":"msg_02","type":"message","role":"assistant","model":"claude-opus-5-5","content":[{"type":"text","text":"Fixed."}],"stop_reason":"end_turn","usage":{"input_tokens":30,"cache_creation_input_tokens":0,"cache_read_input_tokens":86000,"output_tokens":9}},"requestId":"req_02","uuid":"a3","timestamp":"2025-11-29T07:06:46.250Z"}`
	claudeSynthetic  = `{"parentUuid":"a3","sessionId":"nat-1","type":"assistant","message":{"id":"msg_synthetic","model":"<synthetic>","role":"assistant","content":[{"type":"text","text":"API Error"}],"usage":{"input_tokens":0,"output_tokens":0,"cache_creation_input_tokens":0,"cache_read_input_tokens":0}},"uuid":"a4","timestamp":"2025-11-29T07:06:47.000Z","isApiErrorMessage":true}`
)

func TestParseClaudeUsageLine(t *testing.T) {
	r, ok := agentobs.ParseClaudeUsageLine(claudeMsg1Tool)
	want := agentobs.UsageRecord{
		ModelUsage: proto.ModelUsage{
			MessageID: "msg_01", Model: "claude-opus-5-5",
			InputTokens: 1200, OutputTokens: 340, CacheWriteTokens: 5000, CacheReadTokens: 80000,
		},
		AtMs:            1764400000000,
		NativeSessionID: "nat-1",
	}
	if !ok || r != want {
		t.Fatalf("ParseClaudeUsageLine = %+v, %v; want %+v", r, ok, want)
	}
	for _, l := range []string{claudeUserTurn, claudeToolResult, claudeSynthetic, `{"type":"assistant"`, `not json`, ``} {
		if r, ok := agentobs.ParseClaudeUsageLine(l); ok {
			t.Fatalf("ParseClaudeUsageLine(%q) = %+v, want none", l, r)
		}
	}
}

func appendLines(t *testing.T, path string, text string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if _, err := f.WriteString(text); err != nil {
		t.Fatal(err)
	}
}

func ids(recs []agentobs.UsageRecord) []string {
	out := make([]string, 0, len(recs))
	for _, r := range recs {
		out = append(out, r.MessageID)
	}
	return out
}

func TestUsageTailerYieldsEachMessageOnceAtItsFullestCount(t *testing.T) {
	home, work := t.TempDir(), t.TempDir()
	proj := filepath.Join(home, ".claude", "projects", agentobs.ClaudeProjectSlug(work))
	resumed := filepath.Join(proj, "nat-0.jsonl")
	// History of an earlier run: never reported again.
	appendLines(t, resumed, strings.Replace(claudeMsg2, "msg_02", "msg_old", 1)+"\n")

	now := func() time.Time { return time.UnixMilli(1764400099000) }
	tl := agentobs.NewUsageTailer("claude", home, work, now)
	if tl == nil {
		t.Fatal("no tailer for claude")
	}
	if agentobs.NewUsageTailer("codex", home, work, now) != nil {
		t.Fatal("a tailer for an engine whose transcript this node does not read")
	}
	sess := filepath.Join(proj, "nat-1.jsonl")
	appendLines(t, sess, claudeUserTurn+"\n"+claudeMsg1Think+"\n")
	if got := tl.Poll(); len(got) != 0 {
		t.Fatalf("msg_01 yielded before it is complete: %+v", got)
	}
	// The tool block (fuller count), its result, and msg_02 still being written.
	appendLines(t, sess, claudeMsg1Tool+"\n"+claudeToolResult+"\n"+claudeMsg2[:40])
	got := tl.Poll()
	if len(got) != 1 || got[0].MessageID != "msg_01" || got[0].OutputTokens != 340 || got[0].AtMs != 1764400000000 {
		t.Fatalf("Poll = %+v, want msg_01 once with output_tokens 340", got)
	}
	if got := tl.Poll(); len(got) != 0 {
		t.Fatalf("re-tail yielded again: %+v", got)
	}
	appendLines(t, sess, claudeMsg2[40:]+"\n"+claudeSynthetic+"\n")
	// The engine re-writes a line already counted, in another file too.
	appendLines(t, filepath.Join(proj, "nat-1", "subagents", "agent-a.jsonl"),
		claudeMsg1Tool+"\n"+strings.Replace(claudeMsg2, "msg_02", "msg_sub", 1)+"\n")
	appendLines(t, resumed, claudeMsg1Tool+"\n")
	got = tl.Poll()
	if strings.Join(ids(got), ",") != "msg_02" {
		t.Fatalf("Poll = %v, want msg_02", ids(got))
	}
	got = tl.Drain()
	if strings.Join(ids(got), ",") != "msg_sub" {
		t.Fatalf("Drain = %v, want msg_sub (the last, incomplete one)", ids(got))
	}
	if got := append(tl.Poll(), tl.Drain()...); len(got) != 0 {
		t.Fatalf("yielded again: %v", ids(got))
	}
}

func TestTailTranscriptSkipsAnOversizedLineWhole(t *testing.T) {
	p := filepath.Join(t.TempDir(), "s.jsonl")
	big := `{"type":"user","content":"` + strings.Repeat("x", 300) + `"}`
	appendLines(t, p, big)
	lines, off, err := agentobs.TailTranscriptFile(p, 0, 64)
	if err != nil || len(lines) != 0 || off != 0 {
		t.Fatalf("partial oversized line: %v %d %v", lines, off, err)
	}
	appendLines(t, p, "\n"+claudeMsg2+"\n")
	lines, off, err = agentobs.TailTranscriptFile(p, 0, 64)
	if err != nil || len(lines) != 0 || off != int64(len(big)+1) {
		t.Fatalf("oversized line not skipped: %v %d %v", lines, off, err)
	}
	lines, _, err = agentobs.TailTranscriptFile(p, off, 1<<20)
	if err != nil || len(lines) != 1 || lines[0] != claudeMsg2 {
		t.Fatalf("the line after it: %v %v", lines, err)
	}
}

// GoldenUsagePush is the push this node sends for msg_01 of terminal t7:
// the spawn-core vector's model_usage entry (proto.SpawnCoreGoPush) as the
// node writes it (metadata members in the redactor's sorted order, the
// stable usage key as source_event_id).
const GoldenUsagePush = `{"v":1,"cell_id":"c0","terminal":"t7","fidelity":"session_enriched","latest_key":"n:usage:claude:f2579fafa3c4202ae7d254a28068a655","events":[{"source_event_id":"n:usage:claude:f2579fafa3c4202ae7d254a28068a655","kind":{"name":"agent.observed","detail":{"terminal_address":"t7","engine":"claude","native_session_id":"nat-1","fidelity":"session_enriched","origins":["native_session"],"event_kind":"model_usage","observed_at_ms":1764400000000,"metadata":{"cache_read_tokens":80000,"cache_write_tokens":5000,"input_tokens":1200,"message_id":"msg_01","model":"claude-opus-5-5","output_tokens":340}}}}]}`

func TestModelUsageEventMatchesTheSpawnCoreVector(t *testing.T) {
	r, ok := agentobs.ParseClaudeUsageLine(claudeMsg1Tool)
	if !ok {
		t.Fatal("no usage")
	}
	ev, err := agentobs.BuildModelUsageEvent("t7", "claude", r)
	if err != nil {
		t.Fatal(err)
	}
	if ev.SourceEventID != agentobs.UsageSourceEventID("claude", "msg_01") || !proto.ValidEventKey(ev.SourceEventID) {
		t.Fatalf("source_event_id %q", ev.SourceEventID)
	}
	again, _ := agentobs.BuildModelUsageEvent("t9", "claude", r)
	if again.SourceEventID != ev.SourceEventID {
		t.Fatal("the usage key depends on more than engine and message id")
	}
	body, err := proto.AgentEventsPush{V: 1, CellID: "c0", Terminal: "t7", Fidelity: agentobs.UsageFidelity,
		LatestKey: ev.SourceEventID, Events: []proto.AgentEventEntry{ev}}.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	if string(body) != GoldenUsagePush {
		t.Fatalf("push bytes\n got %s\nwant %s", body, GoldenUsagePush)
	}

	// Read as spawn-core reads it, it is the vector's model.usage exactly.
	ours, err := proto.ParseAgentEventsPush(body)
	if err != nil {
		t.Fatal(err)
	}
	core, err := proto.ParseAgentEventsPush([]byte(spawnCoreGoPush))
	if err != nil {
		t.Fatal(err)
	}
	gotU, err := proto.UsageOf(ours)
	if err != nil {
		t.Fatal(err)
	}
	wantU, err := proto.UsageOf(core)
	if err != nil {
		t.Fatal(err)
	}
	if len(gotU) != 1 || len(wantU) != 1 || gotU[0] != wantU[0] {
		t.Fatalf("usage %+v, spawn-core vector %+v", gotU, wantU)
	}
	// And the entry is the vector's, member for member, but its key.
	a, b := ours.Events[0], core.Events[1]
	a.SourceEventID, b.SourceEventID = "", ""
	if !jsonEqual(t, a, b) {
		t.Fatalf("entry\n got %+v\nwant %+v", a, b)
	}
}

// spawnCoreGoPush: see proto.SpawnCoreGoPush (a _test constant there).
const spawnCoreGoPush = `{"v":1,"cell_id":"c0","terminal":"t7","fidelity":"session_enriched","latest_key":"k-2","events":[{"source_event_id":"n252:t7:k-1","kind":{"name":"agent.observed","detail":{"terminal_address":"t7","engine":"claude","native_session_id":"nat-1","fidelity":"session_enriched","origins":["herdr_pty","native_session"],"event_kind":"tool_started","summary":"Bash: cargo test","observed_at_ms":1764400000000,"metadata":{"tool_name":"Bash"}}}},{"source_event_id":"n252:t7:k-2","kind":{"name":"agent.observed","detail":{"terminal_address":"t7","engine":"claude","native_session_id":"nat-1","fidelity":"session_enriched","origins":["native_session"],"event_kind":"model_usage","observed_at_ms":1764400000000,"metadata":{"message_id":"msg_01","model":"claude-opus-5-5","input_tokens":1200,"output_tokens":340,"cache_write_tokens":5000,"cache_read_tokens":80000}}}}]}`

func jsonEqual(t *testing.T, a, b any) bool {
	t.Helper()
	norm := func(v any) string {
		raw, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		var x any
		if err := json.Unmarshal(raw, &x); err != nil {
			t.Fatal(err)
		}
		out, _ := json.Marshal(x)
		return string(out)
	}
	return norm(a) == norm(b)
}
