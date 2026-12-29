package daemon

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

// Audit 164 P2-5: oversized-line skipping is budget-bounded per pass,
// persisted in Skipping, resumes across passes, respects the pass deadline,
// and only clears/increments LineIdx at the newline or EOF.
func TestUsageCollectorOversizedSkipBoundedResumedAudit164(t *testing.T) {
	tmp := t.TempDir()
	now := time.Now().UTC().Truncate(time.Hour)
	ts := now.Add(5 * time.Minute).Format(time.RFC3339)
	huge := strings.Repeat("x", agentobs.MaxUsageLineBytes+5000)
	valid := claudeUsageLineAudit154(ts)
	path := filepath.Join(tmp, "big.jsonl")
	if err := os.WriteFile(path, []byte(huge+"\n"+valid), 0o600); err != nil {
		t.Fatal(err)
	}
	uc := newUsageCollector(filepath.Join(tmp, "state"), nil, nil, func() string { return "c0" }, nil, nil, nil)
	fixedNow := now.Add(10 * time.Minute)
	uc.now = func() time.Time { return fixedNow }
	fi, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	c := usageCandidate{source: "claude", path: path}
	budget := int64(agentobs.MaxUsageLineBytes)

	n, changed := uc.scanFile(c, fi, budget, fixedNow.Add(time.Minute))
	if !changed || n != budget {
		t.Fatalf("first bounded skip = (%d, %v), want (%d, true)", n, changed, budget)
	}
	mark := uc.state.Files[path]
	if mark.Offset != budget || !mark.Skipping || mark.LineIdx != 0 {
		t.Fatalf("after first skip mark = %+v, want offset=%d skipping=true line_idx=0", mark, budget)
	}

	// An expired pass deadline must not advance an in-progress skip.
	n, changed = uc.scanFile(c, fi, 1<<20, fixedNow.Add(-time.Second))
	if n != 0 || changed {
		t.Fatalf("expired-deadline skip = (%d, %v), want (0, false)", n, changed)
	}
	if mark = uc.state.Files[path]; mark.Offset != budget || !mark.Skipping {
		t.Fatalf("expired-deadline skip mutated mark: %+v", mark)
	}

	// A small budget resumes the persisted skip by at most that budget.
	n, changed = uc.scanFile(c, fi, 100, fixedNow.Add(time.Minute))
	if !changed || n != 100 {
		t.Fatalf("resumed small-budget skip = (%d, %v), want (100, true)", n, changed)
	}
	if mark = uc.state.Files[path]; mark.Offset != budget+100 || !mark.Skipping || mark.LineIdx != 0 {
		t.Fatalf("after resumed skip mark = %+v", mark)
	}

	// A full budget finishes the skipped line and parses the following line.
	n, changed = uc.scanFile(c, fi, budget, fixedNow.Add(time.Minute))
	if !changed || n <= 100 {
		t.Fatalf("finishing skip = (%d, %v), want progress past 100", n, changed)
	}
	mark = uc.state.Files[path]
	wantEnd := int64(len(huge) + 1 + len(valid))
	if mark.Offset != wantEnd || mark.Skipping || mark.LineIdx != 2 {
		t.Fatalf("final mark = %+v, want offset=%d skipping=false line_idx=2", mark, wantEnd)
	}
	k := bucketMapKey("claude", "deepseek-v4-1-flash-261214", now.UnixMilli())
	if got, ok := uc.state.Buckets[k]; !ok || got.Messages != 1 || got.InputTokens != 42 {
		t.Fatalf("following valid line bucket = (%+v, %v), want 1 message/42 tokens", got, ok)
	}
}

// Audit 164 P2-6: a valid line of exactly MaxUsageLineBytes followed by a
// newline is parsed (the boundary newline is not mistaken for an oversized
// line).
func TestUsageCollectorExactMaxLineParsedAudit164(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Hour)
	ts := now.Add(5 * time.Minute).Format(time.RFC3339)
	prefix := `{"type":"assistant","timestamp":"` + ts + `","message":{"id":"m1","model":"deepseek-v4-1-flash-261214","usage":{"input_tokens":42,"output_tokens":7}},"pad":"`
	suffix := `"}`
	padLen := agentobs.MaxUsageLineBytes - len(prefix) - len(suffix)
	if padLen <= 0 {
		t.Fatalf("prefix+suffix too long: %d", len(prefix)+len(suffix))
	}
	line := prefix + strings.Repeat("a", padLen) + suffix
	if len(line) != agentobs.MaxUsageLineBytes {
		t.Fatalf("fixture line length = %d, want %d", len(line), agentobs.MaxUsageLineBytes)
	}
	tmp := t.TempDir()
	path := filepath.Join(tmp, "exact.jsonl")
	if err := os.WriteFile(path, []byte(line+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	uc := newUsageCollector(filepath.Join(tmp, "state"), nil, nil, func() string { return "c0" }, nil, nil, nil)
	fixedNow := now.Add(10 * time.Minute)
	uc.now = func() time.Time { return fixedNow }
	fi, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	n, changed := uc.scanFile(usageCandidate{source: "claude", path: path}, fi,
		usagePassMaxBytes, fixedNow.Add(usagePassMaxTime))
	if !changed {
		t.Fatal("exact-MaxUsageLineBytes line was dropped instead of parsed")
	}
	if n != int64(len(line))+1 {
		t.Fatalf("consumed = %d, want %d", n, len(line)+1)
	}
	mark := uc.state.Files[path]
	if mark.Offset != int64(len(line))+1 || mark.Skipping || mark.LineIdx != 1 {
		t.Fatalf("mark = %+v, want offset=%d skipping=false line_idx=1", mark, len(line)+1)
	}
	k := bucketMapKey("claude", "deepseek-v4-1-flash-261214", now.UnixMilli())
	if got, ok := uc.state.Buckets[k]; !ok || got.Messages != 1 || got.InputTokens != 42 || got.OutputTokens != 7 {
		t.Fatalf("exact-max line bucket = (%+v, %v), want 1/42/7", got, ok)
	}
}

// Audit 164 P2-7: corrupt legacy state buckets/contribs are dropped or
// clamped so uploads never wedge on validation failure.
func TestUsageCollectorLoadStateDropsInvalidBucketsAudit164(t *testing.T) {
	stateDir := t.TempDir()
	const hourMs int64 = 1_795_600_000_000 - 1_795_600_000_000%proto.HourMs
	validHuge := bucketMapKey("claude", "m", hourMs)
	validNeg := bucketMapKey("codex", "gpt-6.3-astra", hourMs)
	invalidSource := `{"source":"bogus","model":"m","bucket_ms":1795600000000}`
	invalidModel := `{"source":"claude","model":"bad\u0001model","bucket_ms":1795600000000}`
	invalidBucketMs := `{"source":"claude","model":"m","bucket_ms":1795600000001}`
	malformed := `not-json`
	st := usageCollectorState{
		Files: map[string]usageFileMark{
			"/legacy.jsonl": {
				Source: "claude",
				Contrib: map[string]usageBucketVal{
					validHuge:     {Messages: 1, InputTokens: 5}, // ObservedAtMs 0 clamps to 1
					invalidSource: {Messages: 1, ObservedAtMs: hourMs},
					invalidModel:  {Messages: 1, ObservedAtMs: hourMs},
					malformed:     {Messages: 1, ObservedAtMs: hourMs},
				},
			},
		},
		Buckets: map[string]usageBucketVal{
			validHuge:       {Messages: 3, InputTokens: 9, ObservedAtMs: 1 << 60},
			validNeg:        {Messages: 2, OutputTokens: 4, ObservedAtMs: -5},
			invalidSource:   {Messages: 1, ObservedAtMs: hourMs},
			invalidModel:    {Messages: 1, ObservedAtMs: hourMs},
			invalidBucketMs: {Messages: 1, ObservedAtMs: hourMs},
			malformed:       {Messages: 1, ObservedAtMs: hourMs},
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
	if len(uc.state.Buckets) != 2 {
		t.Fatalf("loaded buckets = %d (%+v), want 2 valid buckets", len(uc.state.Buckets), uc.state.Buckets)
	}
	if v := uc.state.Buckets[validHuge]; v.ObservedAtMs != maxUsageCount || v.Messages != 3 || v.InputTokens != 9 {
		t.Fatalf("validHuge normalized = %+v", v)
	}
	if v := uc.state.Buckets[validNeg]; v.ObservedAtMs != 1 || v.Messages != 2 || v.OutputTokens != 4 {
		t.Fatalf("validNeg normalized = %+v", v)
	}
	contrib := uc.state.Files["/legacy.jsonl"].Contrib
	if len(contrib) != 1 {
		t.Fatalf("loaded file contribs = %+v, want only validHuge", contrib)
	}
	if v := contrib[validHuge]; v.ObservedAtMs != 1 || v.Messages != 1 || v.InputTokens != 5 {
		t.Fatalf("valid contrib normalized = %+v", v)
	}
	// The whole loaded state must validate as an upload payload.
	push := proto.NodeUsagePush{V: 1, CellID: "c0"}
	for rawKey, v := range uc.state.Buckets {
		var k usageBucketKey
		if err := json.Unmarshal([]byte(rawKey), &k); err != nil {
			t.Fatalf("valid key %q failed to decode: %v", rawKey, err)
		}
		push.Buckets = append(push.Buckets, proto.NodeUsageBucket{
			Source: k.Source, Model: k.Model, BucketMs: k.BucketMs,
			Messages: v.Messages, InputTokens: v.InputTokens, OutputTokens: v.OutputTokens,
			CacheWriteTokens: v.CacheWriteTokens, CacheReadTokens: v.CacheReadTokens,
			ObservedAtMs: v.ObservedAtMs,
		})
	}
	if err := push.Validate(); err != nil {
		t.Fatalf("normalized loaded state failed upload validation: %v", err)
	}
}
