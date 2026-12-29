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

func exactMaxUsageLineAudit175(ts string) string {
	prefix := `{"type":"assistant","timestamp":"` + ts + `","message":{"id":"m1","model":"deepseek-v4-1-flash-261214","usage":{"input_tokens":42,"output_tokens":7}},"pad":"`
	suffix := `"}`
	padLen := agentobs.MaxUsageLineBytes - len(prefix) - len(suffix)
	return prefix + strings.Repeat("a", padLen) + suffix
}

// Audit 175 P2-1: copytruncate while a mark is Skipping resets cleanly when
// the new file is shorter than the previously recorded mark.Size.
func TestUsageCollectorCopytruncateWhileSkippingResetsAudit175(t *testing.T) {
	tmp := t.TempDir()
	now := time.Now().UTC().Truncate(time.Hour)
	ts := now.Add(5 * time.Minute).Format(time.RFC3339)
	line := claudeUsageLineAudit154(ts)
	path := filepath.Join(tmp, "copytrunc.jsonl")
	if err := os.WriteFile(path, []byte(line), 0o600); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	dev, ino := fileDevIno(fi)
	offset := int64(len(line)) / 2
	if offset <= 0 {
		t.Fatalf("fixture line too short: %d", len(line))
	}
	uc := newUsageCollector(filepath.Join(tmp, "state"), nil, nil, func() string { return "c0" }, nil, nil, nil)
	fixedNow := now.Add(10 * time.Minute)
	uc.now = func() time.Time { return fixedNow }
	uc.state.Files[path] = usageFileMark{
		Dev:      dev,
		Ino:      ino,
		Offset:   offset,
		Size:     int64(len(line)) + 1000,
		ModTime:  fi.ModTime().UnixNano(),
		Source:   "claude",
		Skipping: true,
		Contrib:  map[string]usageBucketVal{},
	}
	if fi.Size() <= offset || fi.Size() >= uc.state.Files[path].Size {
		t.Fatalf("fixture does not straddle offset/size: offset=%d size=%d oldSize=%d", offset, fi.Size(), uc.state.Files[path].Size)
	}

	n, changed := uc.scanFile(usageCandidate{source: "claude", path: path}, fi, usagePassMaxBytes, fixedNow.Add(usagePassMaxTime))
	if !changed || n != int64(len(line)) {
		t.Fatalf("reset scan = (%d, %v), want (%d, true)", n, changed, len(line))
	}
	mark := uc.state.Files[path]
	if mark.Skipping || mark.Offset != int64(len(line)) || mark.LineIdx != 1 {
		t.Fatalf("mark after copytruncate reset = %+v, want offset=%d skipping=false line_idx=1", mark, len(line))
	}
	k := bucketMapKey("claude", "deepseek-v4-1-flash-261214", now.UnixMilli())
	if got, ok := uc.state.Buckets[k]; !ok || got.Messages != 1 || got.InputTokens != 42 || got.OutputTokens != 7 {
		t.Fatalf("bucket after copytruncate reset = (%+v, %v), want 1/42/7", got, ok)
	}
}

// Audit 175 P2-2: persisted file marks with negative fields are dropped on
// load and their attributed contribution is unwound.
func TestUsageCollectorLoadStateDropsNegativeMarksAudit175(t *testing.T) {
	stateDir := t.TempDir()
	const hourMs int64 = 1_795_600_000_000 - 1_795_600_000_000%proto.HourMs
	k := bucketMapKey("claude", "m", hourMs)
	st := usageCollectorState{
		Files: map[string]usageFileMark{
			"/neg-offset.jsonl": {
				Source:  "claude",
				Offset:  -1,
				Size:    10,
				Contrib: map[string]usageBucketVal{k: {Messages: 1, InputTokens: 10, OutputTokens: 3, ObservedAtMs: hourMs + 1}},
			},
			"/neg-size.jsonl": {Source: "claude", Offset: 5, Size: -2},
			"/neg-line.jsonl": {Source: "claude", Offset: 5, Size: 10, LineIdx: -1},
			"/ok.jsonl":       {Source: "claude", Offset: 5, Size: 10, LineIdx: 1},
		},
		Buckets: map[string]usageBucketVal{
			k: {Messages: 1, InputTokens: 10, OutputTokens: 3, ObservedAtMs: hourMs + 1},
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
	if len(uc.state.Files) != 1 {
		t.Fatalf("loaded files = %+v, want only /ok.jsonl", uc.state.Files)
	}
	if mark, ok := uc.state.Files["/ok.jsonl"]; !ok || mark.Offset != 5 || mark.Size != 10 || mark.LineIdx != 1 {
		t.Fatalf("valid mark not preserved: %+v", mark)
	}
	if _, ok := uc.state.Buckets[k]; ok {
		t.Fatalf("invalid mark contribution not unwound: %+v", uc.state.Buckets[k])
	}
}

// Audit 175 P2-2: a Seek error resets the mark instead of repeatedly failing.
func TestUsageCollectorSeekErrorResetsMarkAudit175(t *testing.T) {
	tmp := t.TempDir()
	now := time.Now().UTC().Truncate(time.Hour)
	ts := now.Add(5 * time.Minute).Format(time.RFC3339)
	line := claudeUsageLineAudit154(ts)
	path := filepath.Join(tmp, "seek.jsonl")
	if err := os.WriteFile(path, []byte(line), 0o600); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	dev, ino := fileDevIno(fi)
	k := bucketMapKey("claude", "deepseek-v4-1-flash-261214", now.UnixMilli())
	uc := newUsageCollector(filepath.Join(tmp, "state"), nil, nil, func() string { return "c0" }, nil, nil, nil)
	fixedNow := now.Add(10 * time.Minute)
	uc.now = func() time.Time { return fixedNow }
	uc.state.Buckets[k] = usageBucketVal{Messages: 1, InputTokens: 42, OutputTokens: 7, ObservedAtMs: now.UnixMilli() + 5}
	uc.state.Files[path] = usageFileMark{
		Dev:    dev,
		Ino:    ino,
		Offset: -1,
		Size:   fi.Size(),
		Source: "claude",
		Contrib: map[string]usageBucketVal{k: {
			Messages: 1, InputTokens: 42, OutputTokens: 7, ObservedAtMs: now.UnixMilli() + 5,
		}},
	}
	_, changed := uc.scanFile(usageCandidate{source: "claude", path: path}, fi, usagePassMaxBytes, fixedNow.Add(usagePassMaxTime))
	if !changed {
		t.Fatal("Seek error did not reset the mark")
	}
	mark := uc.state.Files[path]
	if mark.Offset != 0 || mark.Skipping || len(mark.Contrib) != 0 {
		t.Fatalf("mark after Seek error reset = %+v, want offset=0 skipping=false empty contrib", mark)
	}
	if _, ok := uc.state.Buckets[k]; ok {
		t.Fatalf("Seek error reset did not unwind contribution: %+v", uc.state.Buckets[k])
	}
	if _, changed := uc.scanFile(usageCandidate{source: "claude", path: path}, fi, usagePassMaxBytes, fixedNow.Add(usagePassMaxTime)); !changed {
		t.Fatal("rescan after Seek error reset did not process file")
	}
	if got, ok := uc.state.Buckets[k]; !ok || got.Messages != 1 || got.InputTokens != 42 || got.OutputTokens != 7 {
		t.Fatalf("bucket after rescan = (%+v, %v), want 1/42/7", got, ok)
	}
}

// Audit 175 P2-3: oversized lines are classified against MaxUsageLineBytes
// even when the remaining pass budget is smaller; exact-boundary lines are not
// misclassified as oversized.
func TestUsageCollectorBoundaryClassificationReducedBudgetAudit175(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Hour)
	ts := now.Add(5 * time.Minute).Format(time.RFC3339)
	t.Run("oversized with small budget makes skipping progress", func(t *testing.T) {
		tmp := t.TempDir()
		path := filepath.Join(tmp, "huge.jsonl")
		content := strings.Repeat("x", agentobs.MaxUsageLineBytes+500) + "\n" + claudeUsageLineAudit154(ts)
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		fi, err := os.Lstat(path)
		if err != nil {
			t.Fatal(err)
		}
		uc := newUsageCollector(filepath.Join(tmp, "state"), nil, nil, func() string { return "c0" }, nil, nil, nil)
		fixedNow := now.Add(10 * time.Minute)
		uc.now = func() time.Time { return fixedNow }
		c := usageCandidate{source: "claude", path: path}
		const budget = int64(1024)
		n, changed := uc.scanFile(c, fi, budget, fixedNow.Add(time.Minute))
		if !changed || n != budget {
			t.Fatalf("reduced-budget oversized skip = (%d, %v), want (%d, true)", n, changed, budget)
		}
		mark := uc.state.Files[path]
		if mark.Offset != budget || !mark.Skipping || mark.LineIdx != 0 {
			t.Fatalf("mark after reduced-budget skip = %+v, want offset=%d skipping=true", mark, budget)
		}
		n, changed = uc.scanFile(c, fi, budget, fixedNow.Add(2*time.Minute))
		if !changed || n != budget || uc.state.Files[path].Offset != 2*budget {
			t.Fatalf("second reduced-budget skip = (%d, %v) mark=%+v", n, changed, uc.state.Files[path])
		}
	})

	t.Run("exact max with newline not marked skipping", func(t *testing.T) {
		tmp := t.TempDir()
		path := filepath.Join(tmp, "exact.jsonl")
		line := exactMaxUsageLineAudit175(ts)
		if len(line) != agentobs.MaxUsageLineBytes {
			t.Fatalf("fixture line length = %d, want %d", len(line), agentobs.MaxUsageLineBytes)
		}
		if err := os.WriteFile(path, []byte(line+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		fi, err := os.Lstat(path)
		if err != nil {
			t.Fatal(err)
		}
		uc := newUsageCollector(filepath.Join(tmp, "state"), nil, nil, func() string { return "c0" }, nil, nil, nil)
		fixedNow := now.Add(10 * time.Minute)
		uc.now = func() time.Time { return fixedNow }
		n, _ := uc.scanFile(usageCandidate{source: "claude", path: path}, fi, 1024, fixedNow.Add(time.Minute))
		mark := uc.state.Files[path]
		if n != 0 || mark.Offset != 0 || mark.Skipping {
			t.Fatalf("reduced-budget exact-max probe = (%d, %+v), want no progress and not skipping", n, mark)
		}
		// A full pass then parses the exact-boundary line.
		n, changed := uc.scanFile(usageCandidate{source: "claude", path: path}, fi, usagePassMaxBytes, fixedNow.Add(2*time.Minute))
		if !changed || n != int64(len(line))+1 {
			t.Fatalf("full-budget exact-max scan = (%d, %v), want %d/true", n, changed, len(line)+1)
		}
	})
}

// Audit 175 P2-3: an unterminated line of exactly MaxUsageLineBytes at EOF
// returns promptly without spinning or reclassifying it as oversized.
func TestUsageCollectorExactMaxUnterminatedAtEOFAudit175(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Hour)
	ts := now.Add(5 * time.Minute).Format(time.RFC3339)
	tmp := t.TempDir()
	path := filepath.Join(tmp, "exact-eof.jsonl")
	line := exactMaxUsageLineAudit175(ts)
	if err := os.WriteFile(path, []byte(line), 0o600); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Size() != agentobs.MaxUsageLineBytes {
		t.Fatalf("fixture size = %d, want %d", fi.Size(), agentobs.MaxUsageLineBytes)
	}
	uc := newUsageCollector(filepath.Join(tmp, "state"), nil, nil, func() string { return "c0" }, nil, nil, nil)
	fixedNow := now.Add(10 * time.Minute)
	uc.now = func() time.Time { return fixedNow }
	c := usageCandidate{source: "claude", path: path}
	type result struct {
		n       int64
		changed bool
	}
	for pass := 1; pass <= 2; pass++ {
		done := make(chan result, 1)
		go func() {
			n, changed := uc.scanFile(c, fi, usagePassMaxBytes, fixedNow.Add(time.Minute))
			done <- result{n, changed}
		}()
		var r result
		select {
		case r = <-done:
		case <-time.After(5 * time.Second):
			t.Fatalf("pass %d of exact-Max EOF scan did not return (spin)", pass)
		}
		if r.n != 0 {
			t.Fatalf("pass %d consumed = %d, want 0", pass, r.n)
		}
		if pass == 2 && r.changed {
			t.Fatalf("pass 2 unexpectedly changed state for unchanged exact-Max EOF file")
		}
	}
	mark := uc.state.Files[path]
	if mark.Offset != 0 || mark.Skipping {
		t.Fatalf("mark after exact-Max EOF passes = %+v, want offset=0 skipping=false", mark)
	}
	if len(uc.state.Buckets) != 0 {
		t.Fatalf("unterminated exact-Max line was processed: %+v", uc.state.Buckets)
	}
}
