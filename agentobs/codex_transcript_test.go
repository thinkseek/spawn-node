package agentobs

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestSessionTailerFallbackDirsFindHiddenAndSeedCfg(t *testing.T) {
	base := t.TempDir()
	missingPrimary := filepath.Join(base, "home", ".claude") // intentionally absent
	tmpDir := filepath.Join(base, "scratch", "tmp")
	projDir := filepath.Join(tmpDir, ".claude-seed-cfg-12345", "projects", "-ws")
	if err := os.MkdirAll(projDir, 0o700); err != nil {
		t.Fatal(err)
	}
	sess := "sess-seed-1"
	line := `{"type":"assistant","timestamp":"2026-12-20T04:00:00Z","message":{"id":"msg_1","model":"passthrough/deepseek-v4-1-flash-261214","usage":{"input_tokens":100,"output_tokens":20,"cache_creation_input_tokens":0,"cache_read_input_tokens":50}}}` + "\n"
	if err := os.WriteFile(filepath.Join(projDir, sess+".jsonl"), []byte(line), 0o600); err != nil {
		t.Fatal(err)
	}
	tailer := NewSessionTailer(missingPrimary, sess, func(u UsageLine) string { return u.MessageID })
	tailer.SetFallbackDirs(filepath.Join(base, "home", ".claude-cfg"), tmpDir)
	got, complete, err := tailer.Poll(true)
	if err != nil || !complete || len(got) != 1 {
		t.Fatalf("got=%d complete=%v err=%v path=%q", len(got), complete, err, tailer.Path())
	}
	if got[0].Model != "passthrough/deepseek-v4-1-flash-261214" || got[0].InputTokens != 100 || got[0].OutputTokens != 20 || got[0].CacheReadTokens != 50 {
		t.Fatalf("unexpected usage: %+v", got[0])
	}
}

func TestCodexTranscriptTailerResolvesTurnContextModelAndDedupCachedInput(t *testing.T) {
	home := t.TempDir()
	dir := filepath.Join(home, "sessions", "2026", "12", "18")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(dir, "rollout-2026-12-18T11-48-35-01a288fb-8a13-7401-a471-007d154d9b13.jsonl")
	data := `{"timestamp":"2026-12-18T11:48:35Z","type":"turn_context","payload":{"model":"gpt-6.3-astra"}}` + "\n" +
		`{"timestamp":"2026-12-18T11:48:40Z","type":"event_msg","payload":{"type":"token_count","info":{"last_token_usage":{"input_tokens":14331,"cached_input_tokens":12701,"output_tokens":105}}}}` + "\n"
	if err := os.WriteFile(p, []byte(data), 0o600); err != nil {
		t.Fatal(err)
	}
	tailer := NewCodexTranscriptTailer(home, time.Now().Add(-time.Hour), "")
	got, complete, err := tailer.Poll(true)
	if err != nil || !complete || len(got) != 1 {
		t.Fatalf("got=%d complete=%v err=%v", len(got), complete, err)
	}
	if got[0].Model != "gpt-6.3-astra" || got[0].InputTokens != 1630 || got[0].CacheReadTokens != 12701 || got[0].OutputTokens != 105 {
		t.Fatalf("unexpected codex usage: %+v", got[0])
	}
}

func TestCodexTranscriptTailerRefusesSymlinkHomeAndSessions(t *testing.T) {
	base := t.TempDir()
	outside := filepath.Join(base, "outside")
	if err := os.MkdirAll(filepath.Join(outside, "sessions"), 0o700); err != nil {
		t.Fatal(err)
	}
	symHome := filepath.Join(base, "home-codex")
	if err := os.Symlink(outside, symHome); err != nil {
		t.Fatal(err)
	}
	if _, _, err := NewCodexTranscriptTailer(symHome, time.Now().Add(-time.Hour), "").Poll(true); !errors.Is(err, ErrTranscript) {
		t.Fatalf("symlinked codexHome err=%v, want ErrTranscript", err)
	}

	realHome := filepath.Join(base, "real-home")
	if err := os.MkdirAll(realHome, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(outside, "sessions"), filepath.Join(realHome, "sessions")); err != nil {
		t.Fatal(err)
	}
	if _, _, err := NewCodexTranscriptTailer(realHome, time.Now().Add(-time.Hour), "").Poll(true); !errors.Is(err, ErrTranscript) {
		t.Fatalf("symlinked sessions dir err=%v, want ErrTranscript", err)
	}
}

func TestCodexTranscriptTailerRefusesAncestorSymlinkSwapAfterDiscovery(t *testing.T) {
	base := t.TempDir()
	home := filepath.Join(base, "codex")
	dir := filepath.Join(home, "sessions", "2026", "12", "18")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	name := "rollout-2026-12-18T11-48-35-01a288fb-8a13-7401-a471-007d154d9b13.jsonl"
	data := `{"timestamp":"2026-12-18T11:48:35Z","type":"turn_context","payload":{"model":"gpt-6.3-astra"}}` + "\n" +
		`{"timestamp":"2026-12-18T11:48:40Z","type":"event_msg","payload":{"type":"token_count","info":{"last_token_usage":{"input_tokens":100,"output_tokens":10}}}}` + "\n"
	if err := os.WriteFile(filepath.Join(dir, name), []byte(data), 0o600); err != nil {
		t.Fatal(err)
	}
	tailer := NewCodexTranscriptTailer(home, time.Now().Add(-time.Hour), "")
	got, complete, err := tailer.Poll(true)
	if err != nil || !complete || len(got) != 1 {
		t.Fatalf("initial poll: got=%d complete=%v err=%v", len(got), complete, err)
	}
	outside := filepath.Join(base, "outside")
	if err := os.MkdirAll(outside, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(outside, name), []byte(data), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.RemoveAll(dir); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, dir); err != nil {
		t.Fatal(err)
	}
	if got, _, err := tailer.Poll(true); !errors.Is(err, ErrTranscript) || len(got) != 0 {
		t.Fatalf("ancestor symlink swap: got=%+v err=%v, want ErrTranscript", got, err)
	}
}
