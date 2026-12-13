package agentobs

import (
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/thinkseek/spawn-node/proto"
)

// TestRealClaudeTranscriptReportsNativeUsage reads a real Claude Code
// transcript already on this host (no synthetic line) through the same
// tailer the node runs and builds both events the wire carries: the
// six-member model_usage entry and the native_session usage report.
// Opt in with SPAWN_E2E_ENGINES=1 (it needs an operator's ~/.claude).
func TestRealClaudeTranscriptReportsNativeUsage(t *testing.T) {
	if os.Getenv("SPAWN_E2E_ENGINES") != "1" {
		t.Skip("set SPAWN_E2E_ENGINES=1 to read this host's real Claude transcript")
	}
	home, err := os.UserHomeDir()
	if err != nil {
		t.Fatal(err)
	}
	cfg := filepath.Join(home, ".claude")
	files, _ := filepath.Glob(filepath.Join(cfg, "projects", "*", "*.jsonl"))
	if len(files) == 0 {
		t.Skip("no Claude transcript on this host")
	}
	sort.Slice(files, func(i, j int) bool {
		a, _ := os.Stat(files[i])
		b, _ := os.Stat(files[j])
		return a.ModTime().After(b.ModTime())
	})
	session := strings.TrimSuffix(filepath.Base(files[0]), ".jsonl")
	tailer := NewSessionTailer(cfg, session, func(u UsageLine) string {
		return UsageKey("e2e", "t1", u.ModelUsage)
	})
	lines, complete, err := tailer.Poll(true)
	if err != nil || !complete || len(lines) == 0 {
		t.Fatalf("real transcript %s: %d lines, complete %v, err %v", files[0], len(lines), complete, err)
	}
	line := lines[len(lines)-1]
	if line.MessageID == "" || line.Model == "" ||
		line.InputTokens+line.OutputTokens+line.CacheWriteTokens+line.CacheReadTokens == 0 {
		t.Fatalf("real usage line %+v", line)
	}
	usage, err := BuildUsageEvent("e2e00000", "t1", "claude", session, line)
	if err != nil {
		t.Fatal(err)
	}
	if usage.Kind.Detail.EventKind != proto.ModelUsageEventKind {
		t.Fatalf("usage event kind %q", usage.Kind.Detail.EventKind)
	}
	report, err := proto.BuildUsageReportEvent("e2e00000", "t1", "claude", session, proto.UsageReport{
		Attempt:        1,
		Source:         proto.UsageReportNativeSession,
		RequestedModel: line.Model,
		ReportedModel:  line.Model,
		SampledAtMs:    line.AtMs,
	})
	if err != nil {
		t.Fatal(err)
	}
	if report.Kind.Detail.EventKind != proto.UsageReportEventKind {
		t.Fatalf("report event kind %q", report.Kind.Detail.EventKind)
	}
	if !strings.Contains(string(report.Kind.Detail.Metadata), `"source":"native_session"`) {
		t.Fatalf("report metadata %s", report.Kind.Detail.Metadata)
	}
}
