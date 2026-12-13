package agentobs

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/thinkseek/spawn-node/proto"
)

func writeAgyTranscript(t *testing.T, home, convID, body string) string {
	t.Helper()
	dir := filepath.Join(home, ".gemini", "antigravity-cli", "brain", convID, ".system_generated", "logs")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(dir, "transcript.jsonl")
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestAgyTranscriptTailerProgressiveRewriteAndDedup(t *testing.T) {
	home := t.TempDir()
	convID := "11111111-2222-3333-4444-555555555555"
	start := time.Now()
	tailer := NewAgyTranscriptTailer(home, start, "")

	// Before brain/ exists, Poll is a clean complete no-op.
	evs, complete, err := tailer.Poll(false)
	if err != nil || !complete || len(evs) != 0 || tailer.SessionID() != "" {
		t.Fatalf("initial empty poll = (%d, %v, %v, %q)", len(evs), complete, err, tailer.SessionID())
	}

	// Step 1 starts RUNNING with two tool calls.
	step1Running := `{"step_index":1,"type":"PLANNER_RESPONSE","status":"RUNNING","created_at":"2026-12-13T10:00:01Z","model":"gemini-4-neon","tool_calls":[{"name":"read_file","args":{"Path":"/repo/agentexec/executor.go"}},{"name":"run_command","args":{"CommandLine":"go test ./...","toolSummary":"Unit tests"}}]}` + "\n"
	p := writeAgyTranscript(t, home, convID, step1Running)

	evs, complete, err = tailer.Poll(false)
	if err != nil || !complete {
		t.Fatalf("poll 1 = (%d, %v, %v)", len(evs), complete, err)
	}
	if tailer.SessionID() != convID {
		t.Fatalf("SessionID = %q, want %q", tailer.SessionID(), convID)
	}
	if len(evs) != 2 || evs[0].EventKind != "tool_started" || evs[1].EventKind != "tool_started" {
		t.Fatalf("poll 1 events = %+v", evs)
	}
	if evs[0].Summary != "read_file: agentexec/executor.go" {
		t.Fatalf("tool 0 summary = %q", evs[0].Summary)
	}
	if evs[1].Summary != "run_command: Unit tests" {
		t.Fatalf("tool 1 summary = %q", evs[1].Summary)
	}

	// Unchanged file yields zero events.
	evs, complete, err = tailer.Poll(false)
	if err != nil || !complete || len(evs) != 0 {
		t.Fatalf("unchanged poll = (%d, %v, %v)", len(evs), complete, err)
	}

	// In-place rewrite (O_TRUNC, same inode): step 1 becomes DONE with content
	// and token usage, step 2 begins RUNNING.
	step1Done := `{"step_index":1,"type":"PLANNER_RESPONSE","status":"DONE","created_at":"2026-12-13T10:00:05Z","model":"gemini-4-neon","content":"\n  Fixed SpawnManaged labels.\nSecond detail line.","input_tokens":1200,"cache_read_tokens":400,"output_tokens":85,"tool_calls":[{"name":"read_file","args":{"Path":"/repo/agentexec/executor.go"}},{"name":"run_command","args":{"CommandLine":"go test ./...","toolSummary":"Unit tests"}}]}` + "\n"
	step2Running := `{"step_index":2,"type":"PLANNER_RESPONSE","status":"RUNNING","created_at":"2026-12-13T10:00:06Z","model":"gemini-4-neon","tool_calls":[{"name":"edit_file","args":{"TargetFile":"/repo/agentexec/observe_discover.go"}}]}` + "\n"
	if err := os.WriteFile(p, []byte(step1Done+step2Running), 0o600); err != nil {
		t.Fatal(err)
	}

	evs, complete, err = tailer.Poll(false)
	if err != nil || !complete {
		t.Fatalf("poll 2 = (%d, %v, %v)", len(evs), complete, err)
	}
	wantKinds := []string{"tool_completed", "tool_completed", "assistant_message", "model_usage", "tool_started"}
	if len(evs) != len(wantKinds) {
		t.Fatalf("poll 2 got %d events, want %d: %+v", len(evs), len(wantKinds), evs)
	}
	for i, wk := range wantKinds {
		if evs[i].EventKind != wk {
			t.Fatalf("poll 2 event[%d] kind = %q, want %q", i, evs[i].EventKind, wk)
		}
	}
	if evs[2].Summary != "Fixed SpawnManaged labels." {
		t.Fatalf("assistant_message summary = %q", evs[2].Summary)
	}
	if evs[3].Usage == nil || evs[3].Usage.MessageID != "agy:"+convID+":1" ||
		evs[3].Usage.Model != "gemini-4-neon" || evs[3].Usage.InputTokens != 1200 ||
		evs[3].Usage.OutputTokens != 85 || evs[3].Usage.CacheReadTokens != 400 ||
		evs[3].Usage.CacheWriteTokens != 0 {
		t.Fatalf("unexpected model_usage = %+v", evs[3].Usage)
	}

	// Atomic rename + shorter file (truncated): step 2 fails with ERROR.
	step2Err := `{"step_index":2,"type":"PLANNER_RESPONSE","status":"ERROR","created_at":"2026-12-13T10:00:09Z","model":"gemini-4-neon","error":"tool execution failed","tool_calls":[{"name":"edit_file","args":{"TargetFile":"/repo/agentexec/observe_discover.go"}}]}` + "\n"
	tmp := p + ".tmp"
	if err := os.WriteFile(tmp, []byte(step2Err), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(tmp, p); err != nil {
		t.Fatal(err)
	}

	evs2, complete, err := tailer.Poll(true)
	if err != nil || !complete {
		t.Fatalf("poll 3 = (%d, %v, %v)", len(evs2), complete, err)
	}
	if len(evs2) != 2 || evs2[0].EventKind != "tool_completed" || evs2[1].EventKind != "error_observed" {
		t.Fatalf("poll 3 events = %+v", evs2)
	}
	var tcMeta struct {
		ToolName   string `json:"tool_name"`
		ToolCallID string `json:"tool_call_id"`
		OK         bool   `json:"ok"`
	}
	if err := json.Unmarshal(evs2[0].Metadata, &tcMeta); err != nil {
		t.Fatal(err)
	}
	if tcMeta.ToolName != "edit_file" || tcMeta.ToolCallID != "agy:"+convID+":2:0" || tcMeta.OK {
		t.Fatalf("tool_completed error meta = %+v", tcMeta)
	}
	if evs2[1].Summary != "tool execution failed" {
		t.Fatalf("error_observed summary = %q", evs2[1].Summary)
	}

	// Verify wire encoding & contract parity (AgentEventsPush + proto.UsageOf).
	var entries []proto.AgentEventEntry
	for _, ev := range append(evs, evs2...) {
		entry, err := BuildAgyEvent("boot12345678", "a-agy1", "agy", ev)
		if err != nil {
			t.Fatalf("BuildAgyEvent(%s): %v", ev.EventKind, err)
		}
		if entry.Kind.Detail.Fidelity != UsageFidelity {
			t.Fatalf("fidelity = %q", entry.Kind.Detail.Fidelity)
		}
		if len(entry.Kind.Detail.Origins) != 1 || entry.Kind.Detail.Origins[0] != UsageOrigin {
			t.Fatalf("origins = %v", entry.Kind.Detail.Origins)
		}
		if entry.Kind.Detail.Engine == nil || *entry.Kind.Detail.Engine != "agy" {
			t.Fatalf("engine = %v", entry.Kind.Detail.Engine)
		}
		if entry.Kind.Detail.NativeSessionID == nil || *entry.Kind.Detail.NativeSessionID != convID {
			t.Fatalf("native_session_id = %v", entry.Kind.Detail.NativeSessionID)
		}
		if entry.Kind.Detail.ObservedAtMs == nil || *entry.Kind.Detail.ObservedAtMs <= 0 {
			t.Fatalf("observed_at_ms = %v", entry.Kind.Detail.ObservedAtMs)
		}
		entries = append(entries, entry)
	}
	push := proto.AgentEventsPush{
		V: 1, CellID: "cell-1", Terminal: "a-agy1", Fidelity: UsageFidelity, Events: entries,
	}
	if _, err := push.Marshal(); err != nil {
		t.Fatalf("AgentEventsPush.Marshal: %v", err)
	}
	usages, err := proto.UsageOf(push)
	if err != nil || len(usages) != 1 {
		t.Fatalf("UsageOf = (%+v, %v)", usages, err)
	}
	if usages[0].InputTokens != 1200 || usages[0].OutputTokens != 85 || usages[0].CacheReadTokens != 400 {
		t.Fatalf("parsed usage = %+v", usages[0])
	}
}

func TestAgyTranscriptTailerSymlinkEscapeRejected(t *testing.T) {
	outside := t.TempDir()
	secretTranscript := filepath.Join(outside, "transcript.jsonl")
	line := `{"step_index":1,"type":"PLANNER_RESPONSE","status":"DONE","created_at":"2026-12-13T10:00:01Z","content":"escaped secret","input_tokens":10,"output_tokens":5}` + "\n"
	if err := os.WriteFile(secretTranscript, []byte(line), 0o600); err != nil {
		t.Fatal(err)
	}
	outsideBrain := filepath.Join(outside, "brain")
	outsideConv := filepath.Join(outsideBrain, "conv-escape")
	if err := os.MkdirAll(filepath.Join(outsideConv, ".system_generated", "logs"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(outsideConv, ".system_generated", "logs", "transcript.jsonl"), []byte(line), 0o600); err != nil {
		t.Fatal(err)
	}

	t.Run("symlinked brain", func(t *testing.T) {
		home := t.TempDir()
		cliDir := filepath.Join(home, ".gemini", "antigravity-cli")
		if err := os.MkdirAll(cliDir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(outsideBrain, filepath.Join(cliDir, "brain")); err != nil {
			t.Fatal(err)
		}
		tailer := NewAgyTranscriptTailer(home, time.Now().Add(-time.Minute), "")
		evs, _, err := tailer.Poll(true)
		if !errors.Is(err, ErrTranscript) || len(evs) != 0 {
			t.Fatalf("expected ErrTranscript for symlinked brain, got (%d, %v)", len(evs), err)
		}
	})

	t.Run("symlinked conv dir explicit resume", func(t *testing.T) {
		home := t.TempDir()
		brainDir := filepath.Join(home, ".gemini", "antigravity-cli", "brain")
		if err := os.MkdirAll(brainDir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(outsideConv, filepath.Join(brainDir, "conv-escape")); err != nil {
			t.Fatal(err)
		}
		tailer := NewAgyTranscriptTailer(home, time.Now().Add(-time.Minute), "conv-escape")
		evs, _, err := tailer.Poll(true)
		if !errors.Is(err, ErrTranscript) || len(evs) != 0 {
			t.Fatalf("expected ErrTranscript for symlinked conv dir, got (%d, %v)", len(evs), err)
		}
	})

	t.Run("symlinked conv dir ignored by scan", func(t *testing.T) {
		home := t.TempDir()
		brainDir := filepath.Join(home, ".gemini", "antigravity-cli", "brain")
		if err := os.MkdirAll(brainDir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(outsideConv, filepath.Join(brainDir, "conv-escape")); err != nil {
			t.Fatal(err)
		}
		tailer := NewAgyTranscriptTailer(home, time.Now().Add(-time.Minute), "")
		evs, _, err := tailer.Poll(true)
		if err != nil || len(evs) != 0 || tailer.SessionID() != "" {
			t.Fatalf("symlinked conv dir must not be opened during scan: (%d, %q, %v)", len(evs), tailer.SessionID(), err)
		}
	})

	t.Run("symlinked transcript.jsonl", func(t *testing.T) {
		home := t.TempDir()
		logsDir := filepath.Join(home, ".gemini", "antigravity-cli", "brain", "conv-good", ".system_generated", "logs")
		if err := os.MkdirAll(logsDir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(secretTranscript, filepath.Join(logsDir, "transcript.jsonl")); err != nil {
			t.Fatal(err)
		}
		tailer := NewAgyTranscriptTailer(home, time.Now().Add(-time.Minute), "")
		evs, _, err := tailer.Poll(true)
		if !errors.Is(err, ErrTranscript) || len(evs) != 0 {
			t.Fatalf("expected ErrTranscript for symlinked transcript.jsonl, got (%d, %v)", len(evs), err)
		}
	})

	t.Run("unsafe resume session segment", func(t *testing.T) {
		home := t.TempDir()
		if err := os.MkdirAll(filepath.Join(home, ".gemini", "antigravity-cli", "brain"), 0o700); err != nil {
			t.Fatal(err)
		}
		for _, bad := range []string{"../escape", "a/b", "..", ".hidden"} {
			tailer := NewAgyTranscriptTailer(home, time.Now(), bad)
			if _, _, err := tailer.Poll(true); err == nil {
				t.Fatalf("expected error for unsafe resume session id %q", bad)
			}
		}
	})
}

func TestAgyTranscriptTailerSecretRedactionAndBounds(t *testing.T) {
	home := t.TempDir()
	convID := "conv-redact"
	longTail := strings.Repeat("x", 300)
	body := `{"step_index":1,"type":"PLANNER_RESPONSE","status":"DONE","created_at":"2026-12-13T10:00:01Z","model":"gemini-4-neon","content":"Bearer sk-ant-api03-SUPERSECRETKEY1234567890 ` + longTail + `","error":"failed with api_key=sk-proj-ANOTHERSECRET9876543210","tool_calls":[{"name":"run_command","args":{"CommandLine":"curl -H 'Authorization: Bearer ghp_1234567890abcdefghijklmnopqrstuvwx' https://api.example.com","toolSummary":"Deploy with token=ghp_1234567890abcdefghijklmnopqrstuvwx"}}]}` + "\n"
	writeAgyTranscript(t, home, convID, body)

	tailer := NewAgyTranscriptTailer(home, time.Now().Add(-time.Minute), "")
	evs, _, err := tailer.Poll(true)
	if err != nil {
		t.Fatal(err)
	}
	if len(evs) != 4 {
		t.Fatalf("expected 4 events (tool_started, tool_completed, assistant_message, error_observed), got %d: %+v", len(evs), evs)
	}
	for _, ev := range evs {
		entry, err := BuildAgyEvent("boot1234", "a-1", "agy", ev)
		if err != nil {
			t.Fatal(err)
		}
		raw, _ := json.Marshal(entry)
		text := string(raw)
		for _, leak := range []string{
			"SUPERSECRETKEY1234567890",
			"ANOTHERSECRET9876543210",
			"ghp_1234567890abcdefghijklmnopqrstuvwx",
			"curl -H",
			"https://api.example.com",
		} {
			if strings.Contains(text, leak) {
				t.Fatalf("secret or raw CommandLine leaked in %s: %s", ev.EventKind, text)
			}
		}
		if entry.Kind.Detail.Summary != nil {
			capBytes := MaxAgySummaryBytes
			if ev.EventKind == "assistant_message" {
				capBytes = MaxAgyAssistantSummaryBytes
			}
			if len(*entry.Kind.Detail.Summary) > capBytes {
				t.Fatalf("%s summary len %d > %d", ev.EventKind, len(*entry.Kind.Detail.Summary), capBytes)
			}
		}
	}
}

func TestAgyTranscriptTailerSessionSelection(t *testing.T) {
	home := t.TempDir()
	now := time.Now()
	oldLine := `{"step_index":1,"type":"PLANNER_RESPONSE","status":"DONE","created_at":"2026-12-13T09:00:00Z","content":"old session"}` + "\n"
	midLine := `{"step_index":1,"type":"PLANNER_RESPONSE","status":"DONE","created_at":"2026-12-13T10:00:00Z","content":"mid session"}` + "\n"
	newLine := `{"step_index":1,"type":"PLANNER_RESPONSE","status":"DONE","created_at":"2026-12-13T10:00:02Z","content":"new session"}` + "\n"

	pOld := writeAgyTranscript(t, home, "conv-old", oldLine)
	pMid := writeAgyTranscript(t, home, "conv-mid", midLine)
	pNew := writeAgyTranscript(t, home, "conv-new", newLine)

	oldTime := now.Add(-10 * time.Minute)
	midTime := now.Add(-1 * time.Second)
	newTime := now.Add(1 * time.Second)
	setConvTimes := func(p string, ts time.Time) {
		_ = os.Chtimes(p, ts, ts)
		_ = os.Chtimes(filepath.Dir(filepath.Dir(filepath.Dir(p))), ts, ts)
	}
	setConvTimes(pOld, oldTime)
	setConvTimes(pMid, midTime)
	setConvTimes(pNew, newTime)

	// Discovery picks most recently modified session >= jobStart - 2s and locks onto it.
	tailer := NewAgyTranscriptTailer(home, now, "")
	evs, _, err := tailer.Poll(true)
	if err != nil {
		t.Fatal(err)
	}
	if tailer.SessionID() != "conv-new" || len(evs) != 1 || evs[0].Summary != "new session" {
		t.Fatalf("discovered = (%q, %+v)", tailer.SessionID(), evs)
	}

	// Even if another session is touched later, tailer stays locked on conv-new.
	later := now.Add(5 * time.Second)
	setConvTimes(pMid, later)
	evs, _, err = tailer.Poll(true)
	if err != nil || len(evs) != 0 || tailer.SessionID() != "conv-new" {
		t.Fatalf("expected locked session conv-new, got (%q, %d, %v)", tailer.SessionID(), len(evs), err)
	}

	// Explicit resumeSessionID picks conv-old even though it predates jobStart.
	resumed := NewAgyTranscriptTailer(home, now, "conv-old")
	evs, _, err = resumed.Poll(true)
	if err != nil {
		t.Fatal(err)
	}
	if resumed.SessionID() != "conv-old" || len(evs) != 1 || evs[0].Summary != "old session" {
		t.Fatalf("resumed = (%q, %+v)", resumed.SessionID(), evs)
	}

	// Only old sessions exist -> nothing selected.
	homeOldOnly := t.TempDir()
	pOnlyOld := writeAgyTranscript(t, homeOldOnly, "conv-stale", oldLine)
	setConvTimes(pOnlyOld, oldTime)
	stale := NewAgyTranscriptTailer(homeOldOnly, now, "")
	evs, complete, err := stale.Poll(true)
	if err != nil || !complete || len(evs) != 0 || stale.SessionID() != "" {
		t.Fatalf("stale-only home should select nothing, got (%q, %d, %v, %v)", stale.SessionID(), len(evs), complete, err)
	}
}
