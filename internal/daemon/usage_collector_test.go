package daemon

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/thinkseek/spawn-node/proto"
)

func TestUsageCollectorExcludesEngineHomesAndReadsT3AgyAndClaude(t *testing.T) {
	tmp := t.TempDir()
	home := filepath.Join(tmp, "user")
	excluded := filepath.Join(tmp, "engine-home")
	claudeDir := filepath.Join(home, ".claude", "projects", "proj-a")
	exclClaudeDir := filepath.Join(excluded, "projects", "proj-b")
	t3AgyDir := filepath.Join(home, ".t3", "userdata", "providers", "antigravity", "abc", "antigravity-acp", "brain", "conv-1", ".system_generated", "logs")
	codexDir := filepath.Join(home, ".codex", "sessions", "2026", "12", "26")
	for _, d := range []string{claudeDir, exclClaudeDir, t3AgyDir, codexDir} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	now := time.Now().UTC().Truncate(time.Hour)
	ts := now.Add(5 * time.Minute).Format(time.RFC3339)

	// Claude streaming chunks with same message.id should dedupe keeping max output_tokens.
	claudeLines := `{"type":"assistant","timestamp":"` + ts + `","message":{"id":"m1","model":"deepseek-v4-1-flash-261214","usage":{"input_tokens":100,"output_tokens":5}}}` + "\n" +
		`{"type":"assistant","timestamp":"` + ts + `","message":{"id":"m1","model":"deepseek-v4-1-flash-261214","usage":{"input_tokens":100,"output_tokens":25}}}` + "\n"
	if err := os.WriteFile(filepath.Join(claudeDir, "s.jsonl"), []byte(claudeLines), 0o600); err != nil {
		t.Fatal(err)
	}
	// Excluded engine-home file must never be scanned.
	if err := os.WriteFile(filepath.Join(exclClaudeDir, "s.jsonl"), []byte(claudeLines), 0o600); err != nil {
		t.Fatal(err)
	}
	// T3 AGY transcript.
	agyLine := `{"type":"PLANNER_RESPONSE","status":"DONE","model":"gemini-4-neon","created_at":"` + ts + `","input_tokens":200,"output_tokens":40,"cache_read_tokens":50}` + "\n"
	if err := os.WriteFile(filepath.Join(t3AgyDir, "transcript.jsonl"), []byte(agyLine), 0o600); err != nil {
		t.Fatal(err)
	}
	// Codex transcript.
	codexLines := `{"type":"turn_context","timestamp":"` + ts + `","payload":{"model":"gpt-6.3-astra"}}` + "\n" +
		`{"type":"event_msg","timestamp":"` + ts + `","payload":{"type":"token_count","info":{"last_token_usage":{"input_tokens":500,"cached_input_tokens":200,"output_tokens":30}}}}` + "\n"
	if err := os.WriteFile(filepath.Join(codexDir, "rollout.jsonl"), []byte(codexLines), 0o600); err != nil {
		t.Fatal(err)
	}

	uc := newUsageCollector(
		filepath.Join(tmp, "state"),
		nil,
		nil,
		func() string { return "c0" },
		func() []string { return []string{home, excluded} },
		func() []string { return []string{excluded} },
		nil,
	)
	uc.now = func() time.Time { return now.Add(10 * time.Minute) }
	if !uc.scanPass(context.Background(), uc.now()) {
		t.Fatal("expected scanPass to discover usage")
	}
	hourMs := now.UnixMilli()
	ck := bucketMapKey("claude", "deepseek-v4-1-flash-261214", hourMs)
	if got := uc.state.Buckets[ck]; got.Messages != 1 || got.InputTokens != 100 || got.OutputTokens != 25 {
		t.Fatalf("unexpected claude bucket (want deduped & excluded): %+v", got)
	}
	ak := bucketMapKey("agy", "gemini-4-neon", hourMs)
	if got := uc.state.Buckets[ak]; got.InputTokens != 200 || got.OutputTokens != 40 || got.CacheReadTokens != 50 {
		t.Fatalf("unexpected agy bucket: %+v", got)
	}
	xk := bucketMapKey("codex", "gpt-6.3-astra", hourMs)
	if got := uc.state.Buckets[xk]; got.InputTokens != 300 || got.CacheReadTokens != 200 || got.OutputTokens != 30 {
		t.Fatalf("unexpected codex bucket: %+v", got)
	}
	if len(uc.state.Buckets) != 3 {
		t.Fatalf("want exactly 3 buckets, got %d: %+v", len(uc.state.Buckets), uc.state.Buckets)
	}

	// Truncating claude file and rewriting with smaller output must replace its contribution cleanly.
	smaller := `{"type":"assistant","timestamp":"` + ts + `","message":{"id":"m2","model":"deepseek-v4-1-flash-261214","usage":{"input_tokens":10,"output_tokens":2}}}` + "\n"
	if err := os.WriteFile(filepath.Join(claudeDir, "s.jsonl"), []byte(smaller), 0o600); err != nil {
		t.Fatal(err)
	}
	uc.scanPass(context.Background(), uc.now())
	if got := uc.state.Buckets[ck]; got.InputTokens != 10 || got.OutputTokens != 2 || got.Messages != 1 {
		t.Fatalf("truncation should reset contribution, got %+v", got)
	}
	if hourMs%proto.HourMs != 0 {
		t.Fatal("hourMs misaligned")
	}
}

func TestUsageCollectorScansCodexArchivedSessionsWithoutRenameDoubleCount(t *testing.T) {
	tmp := t.TempDir()
	home := filepath.Join(tmp, "user")
	sessionsDir := filepath.Join(home, ".codex", "sessions", "2026", "12", "27")
	archivedDir := filepath.Join(home, ".codex", "archived_sessions")
	agyAppDir := filepath.Join(home, ".gemini", "antigravity", "brain", "conv-app", ".system_generated", "logs")
	for _, d := range []string{sessionsDir, archivedDir, agyAppDir} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	now := time.Now().UTC().Truncate(time.Hour)
	ts := now.Add(5 * time.Minute).Format(time.RFC3339)

	// (a) File directly inside ~/.codex/archived_sessions.
	archOnly := filepath.Join(archivedDir, "rollout-archived.jsonl")
	archContent := `{"type":"turn_context","timestamp":"` + ts + `","payload":{"model":"gpt-6.3-astra"}}` + "\n" +
		`{"type":"event_msg","timestamp":"` + ts + `","payload":{"type":"token_count","info":{"last_token_usage":{"input_tokens":400,"cached_input_tokens":100,"output_tokens":20}}}}` + "\n"
	if err := os.WriteFile(archOnly, []byte(archContent), 0o600); err != nil {
		t.Fatal(err)
	}

	// (b) Live file in sessions/, later renamed into archived_sessions/ and appended.
	livePath := filepath.Join(sessionsDir, "rollout-live.jsonl")
	liveContent := `{"type":"turn_context","timestamp":"` + ts + `","payload":{"model":"gpt-6.3-astra"}}` + "\n" +
		`{"type":"event_msg","timestamp":"` + ts + `","payload":{"type":"token_count","info":{"last_token_usage":{"input_tokens":200,"cached_input_tokens":50,"output_tokens":10}}}}` + "\n"
	if err := os.WriteFile(livePath, []byte(liveContent), 0o600); err != nil {
		t.Fatal(err)
	}

	// (c) Antigravity App brain transcript under ~/.gemini/antigravity/brain.
	agyLine := `{"type":"PLANNER_RESPONSE","status":"DONE","model":"gemini-4-neon","created_at":"` + ts + `","input_tokens":300,"output_tokens":30,"cache_read_tokens":40}` + "\n"
	if err := os.WriteFile(filepath.Join(agyAppDir, "transcript.jsonl"), []byte(agyLine), 0o600); err != nil {
		t.Fatal(err)
	}

	uc := newUsageCollector(
		filepath.Join(tmp, "state"),
		nil,
		nil,
		func() string { return "c0" },
		func() []string { return []string{home} },
		nil,
		nil,
	)
	uc.now = func() time.Time { return now.Add(10 * time.Minute) }
	if !uc.scanPass(context.Background(), uc.now()) {
		t.Fatal("expected initial scanPass to discover usage")
	}

	hourMs := now.UnixMilli()
	xk := bucketMapKey("codex", "gpt-6.3-astra", hourMs)
	if got := uc.state.Buckets[xk]; got.Messages != 2 || got.InputTokens != 450 || got.CacheReadTokens != 150 || got.OutputTokens != 30 {
		t.Fatalf("initial codex bucket mismatch: %+v", got)
	}
	ak := bucketMapKey("agy", "gemini-4-neon", hourMs)
	if got := uc.state.Buckets[ak]; got.Messages != 1 || got.InputTokens != 300 || got.OutputTokens != 30 || got.CacheReadTokens != 40 {
		t.Fatalf("agy app brain bucket mismatch: %+v", got)
	}

	// Rename livePath into archived_sessions/ (same filesystem/inode), expect zero double-count.
	movedPath := filepath.Join(archivedDir, "rollout-live.jsonl")
	if err := os.Rename(livePath, movedPath); err != nil {
		t.Fatal(err)
	}
	if !uc.scanPass(context.Background(), uc.now()) {
		t.Fatal("expected scanPass to report state migration on rename")
	}
	if _, stillOld := uc.state.Files[livePath]; stillOld {
		t.Fatalf("old path should be removed from state.Files after rename")
	}
	if _, hasNew := uc.state.Files[movedPath]; !hasNew {
		t.Fatalf("new path missing from state.Files after rename")
	}
	if got := uc.state.Buckets[xk]; got.Messages != 2 || got.InputTokens != 450 || got.CacheReadTokens != 150 || got.OutputTokens != 30 {
		t.Fatalf("rename double-counted prior codex turn: %+v", got)
	}

	// Append a new turn to the renamed file; only the new turn should be added.
	f, err := os.OpenFile(movedPath, os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	extra := `{"type":"event_msg","timestamp":"` + ts + `","payload":{"type":"token_count","info":{"last_token_usage":{"input_tokens":100,"cached_input_tokens":20,"output_tokens":5}}}}` + "\n"
	if _, err := f.WriteString(extra); err != nil {
		f.Close()
		t.Fatal(err)
	}
	f.Close()
	if !uc.scanPass(context.Background(), uc.now()) {
		t.Fatal("expected scanPass to read appended line after rename")
	}
	if got := uc.state.Buckets[xk]; got.Messages != 3 || got.InputTokens != 530 || got.CacheReadTokens != 170 || got.OutputTokens != 35 {
		t.Fatalf("post-rename append mismatch: %+v", got)
	}
}
