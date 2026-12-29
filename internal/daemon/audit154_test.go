package daemon

import (
	"context"
	"encoding/json"
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/thinkseek/spawn-node/agentobs"
	"github.com/thinkseek/spawn-node/proto"
)

func claudeUsageLineAudit154(ts string) string {
	return `{"type":"assistant","timestamp":"` + ts + `","message":{"id":"m1","model":"deepseek-v4-1-flash-261214","usage":{"input_tokens":42,"output_tokens":7}}}` + "\n"
}

// Audit 154 P2-6: an oversized transcript line is skipped cleanly without
// stalling subsequent valid lines or leaving the scanner stuck on ErrTooLong.
func TestUsageCollectorSkipsOversizedLineAndProcessesFollowingAudit154(t *testing.T) {
	tmp := t.TempDir()
	home := filepath.Join(tmp, "user")
	projDir := filepath.Join(home, ".claude", "projects", "proj-a")
	if err := os.MkdirAll(projDir, 0o755); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Hour)
	ts := now.Add(5 * time.Minute).Format(time.RFC3339)
	oversized := `{"x":"` + strings.Repeat("a", agentobs.MaxUsageLineBytes+10) + `"}` + "\n"
	path := filepath.Join(projDir, "s.jsonl")
	if err := os.WriteFile(path, []byte(oversized+claudeUsageLineAudit154(ts)), 0o600); err != nil {
		t.Fatal(err)
	}
	uc := newUsageCollector(
		filepath.Join(tmp, "state"), nil, nil,
		func() string { return "c0" },
		func() []string { return []string{home} }, nil, nil,
	)
	uc.now = func() time.Time { return now.Add(10 * time.Minute) }
	if !uc.scanPass(context.Background(), uc.now()) {
		t.Fatal("first scanPass did not report oversized-line skip")
	}
	if _, ok := uc.state.Files[path]; !ok {
		t.Fatal("oversized-line skip did not advance file state")
	}
	if len(uc.state.Buckets) != 0 {
		t.Fatalf("valid line after oversized line was expected on next pass, got buckets %+v", uc.state.Buckets)
	}
	if !uc.scanPass(context.Background(), uc.now()) {
		t.Fatal("second scanPass did not process following valid line")
	}
	k := bucketMapKey("claude", "deepseek-v4-1-flash-261214", now.UnixMilli())
	if got, ok := uc.state.Buckets[k]; !ok || got.Messages != 1 || got.InputTokens != 42 || got.OutputTokens != 7 {
		t.Fatalf("bucket after oversized-line skip = (%+v, %v), want 1 message/42/7", got, ok)
	}
}

// Audit 154 P2-6: unterminated lines wait for their newline; unterminated
// oversized lines are skipped to EOF so the pass budget never stalls.
func TestUsageCollectorUnterminatedLinesAudit154(t *testing.T) {
	tmp := t.TempDir()
	home := filepath.Join(tmp, "user")
	projDir := filepath.Join(home, ".claude", "projects", "proj-a")
	if err := os.MkdirAll(projDir, 0o755); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Hour)
	ts := now.Add(5 * time.Minute).Format(time.RFC3339)
	partial := strings.TrimSuffix(claudeUsageLineAudit154(ts), "\n")
	path := filepath.Join(projDir, "partial.jsonl")
	if err := os.WriteFile(path, []byte(partial), 0o600); err != nil {
		t.Fatal(err)
	}
	uc := newUsageCollector(
		filepath.Join(tmp, "state"), nil, nil,
		func() string { return "c0" },
		func() []string { return []string{home} }, nil, nil,
	)
	uc.now = func() time.Time { return now.Add(10 * time.Minute) }
	uc.scanPass(context.Background(), uc.now())
	if len(uc.state.Buckets) != 0 {
		t.Fatalf("partial line processed early: %+v", uc.state.Buckets)
	}
	if mark, ok := uc.state.Files[path]; !ok || mark.Offset != 0 {
		t.Fatalf("partial line advanced offset: ok=%v mark=%+v", ok, mark)
	}
	f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString("\n"); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	if !uc.scanPass(context.Background(), uc.now()) {
		t.Fatal("newline-completed line was not processed")
	}
	k := bucketMapKey("claude", "deepseek-v4-1-flash-261214", now.UnixMilli())
	if got, ok := uc.state.Buckets[k]; !ok || got.Messages != 1 {
		t.Fatalf("bucket after newline completion = (%+v, %v), want 1 message", got, ok)
	}
	// Unterminated oversized line: skipped to EOF, no endless re-read stall.
	bigPath := filepath.Join(projDir, "big-unterminated.jsonl")
	big := strings.Repeat("x", agentobs.MaxUsageLineBytes+10)
	if err := os.WriteFile(bigPath, []byte(big), 0o600); err != nil {
		t.Fatal(err)
	}
	if !uc.scanPass(context.Background(), uc.now()) {
		t.Fatal("unterminated oversized line was not skipped")
	}
	// Audit 164 P2-5: one pass skips at most the pass budget; the persisted
	// Skipping mark resumes limited by the budget on subsequent passes.
	if mark, ok := uc.state.Files[bigPath]; !ok || mark.Offset != int64(agentobs.MaxUsageLineBytes) || !mark.Skipping {
		t.Fatalf("state for %s = (%+v, %v), want bounded offset %d with skipping", bigPath, mark, ok, agentobs.MaxUsageLineBytes)
	}
	if !uc.scanPass(context.Background(), uc.now()) {
		t.Fatal("unterminated oversized line remainder was not skipped")
	}
	if mark, ok := uc.state.Files[bigPath]; !ok || mark.Offset != int64(len(big)) || mark.Skipping {
		t.Fatalf("state for %s = (%+v, %v), want final offset %d without skipping", bigPath, mark, ok, len(big))
	}
	if uc.scanPass(context.Background(), uc.now()) {
		t.Fatal("unterminated oversized line caused another state change")
	}
}

// Audit 154 P2-6: legacy loaded state with counts >= 2^53 (or negative) is
// clamped on load so uploads are not wedged forever by validation failure.
func TestUsageCollectorClampsLegacyLoadedStateAudit154(t *testing.T) {
	stateDir := t.TempDir()
	const hourMs int64 = 1_795_600_000_000 - 1_795_600_000_000%proto.HourMs
	k := bucketMapKey("claude", "m", hourMs)
	st := usageCollectorState{
		Files: map[string]usageFileMark{
			"/legacy.jsonl": {
				Source: "claude",
				Contrib: map[string]usageBucketVal{k: {
					Messages:         1 << 60,
					InputTokens:      math.MaxInt64,
					OutputTokens:     -7,
					CacheWriteTokens: 1 << 53,
					CacheReadTokens:  maxUsageCount + 1,
				}},
			},
		},
		Buckets: map[string]usageBucketVal{
			k: {
				Messages:         1 << 60,
				InputTokens:      math.MaxInt64,
				OutputTokens:     -7,
				CacheWriteTokens: 1 << 53,
				CacheReadTokens:  maxUsageCount + 1,
				ObservedAtMs:     hourMs + 1,
			},
		},
	}
	raw, err := json.Marshal(st)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(stateDir, usageStateFileName), raw, 0o600); err != nil {
		t.Fatal(err)
	}
	uc := newUsageCollector(stateDir, nil, nil, nil, nil, nil, nil)
	v, ok := uc.state.Buckets[k]
	if !ok {
		t.Fatal("legacy bucket missing after load")
	}
	for name, got := range map[string]int64{
		"messages": v.Messages, "input": v.InputTokens, "output": v.OutputTokens,
		"cache_write": v.CacheWriteTokens, "cache_read": v.CacheReadTokens,
	} {
		if got < 0 || got >= 1<<53 {
			t.Fatalf("legacy %s count not clamped below 2^53: %d", name, got)
		}
	}
	if v.Messages != maxUsageCount || v.InputTokens != maxUsageCount || v.OutputTokens != 0 ||
		v.CacheWriteTokens != maxUsageCount || v.CacheReadTokens != maxUsageCount {
		t.Fatalf("legacy counts clamped to %+v", v)
	}
	if contrib := uc.state.Files["/legacy.jsonl"].Contrib[k]; contrib.Messages != maxUsageCount || contrib.OutputTokens != 0 {
		t.Fatalf("legacy contrib counts clamped to %+v", contrib)
	}
	push := proto.NodeUsagePush{V: 1, CellID: "c0", Buckets: []proto.NodeUsageBucket{{
		Source: "claude", Model: "m", BucketMs: hourMs,
		Messages: v.Messages, InputTokens: v.InputTokens, OutputTokens: v.OutputTokens,
		CacheWriteTokens: v.CacheWriteTokens, CacheReadTokens: v.CacheReadTokens,
		ObservedAtMs: v.ObservedAtMs,
	}}}
	if err := push.Validate(); err != nil {
		t.Fatalf("clamped legacy bucket failed upload validation: %v", err)
	}
}
