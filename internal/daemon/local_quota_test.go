package daemon

import (
	"context"
	"sync/atomic"
	"testing"
	"time"
)

func TestParseAgyUsageOutput(t *testing.T) {
	raw := []byte(`{"conversation_id":"","status":"SUCCESS","response":"Gemini Models\tWeekly Limit Remaining\t84%\t2026-12-26T23:16:41Z\nGemini Models\tFive Hour Limit Remaining\t91%\t2026-12-21T18:53:00Z\nClaude and GPT models\tWeekly Limit Remaining\t0%\t2026-12-23T16:40:52Z\nClaude and GPT models\tFive Hour Limit Remaining\tdisabled\t\n"}`)
	got := parseAgyUsageOutput(raw, "t3-ac0a3dfd", 1797868800000)
	if len(got) != 2 {
		t.Fatalf("got %d entries, want 2: %+v", len(got), got)
	}
	gem := got[0]
	if gem.Engine != "agy" || gem.Profile != "t3-ac0a3dfd" || gem.Family != "gemini" ||
		gem.RemainingPct == nil || *gem.RemainingPct != 84 ||
		gem.FiveHourPct == nil || *gem.FiveHourPct != 91 ||
		gem.WeeklyPct == nil || *gem.WeeklyPct != 84 || gem.Disabled ||
		gem.ResetAtMs == nil || gem.FiveHourResetAtMs == nil || gem.WeeklyResetAtMs == nil {
		t.Fatalf("unexpected gemini quota: %+v", gem)
	}
	if *gem.FiveHourResetAtMs >= *gem.WeeklyResetAtMs || *gem.ResetAtMs != *gem.FiveHourResetAtMs {
		t.Fatalf("expected split 5h < weekly reset and min ResetAtMs: 5h=%d wk=%d min=%d", *gem.FiveHourResetAtMs, *gem.WeeklyResetAtMs, *gem.ResetAtMs)
	}
	cg := got[1]
	if cg.Family != "claude_gpt" || !cg.Disabled || cg.RemainingPct == nil || *cg.RemainingPct != 0 || cg.WeeklyResetAtMs == nil || cg.FiveHourResetAtMs != nil {
		t.Fatalf("unexpected claude_gpt quota: %+v", cg)
	}
}

func TestLocalQuotaProberCachesAndNotifiesOnChange(t *testing.T) {
	var changes atomic.Int32
	sample := []byte(`{"status":"SUCCESS","response":"Gemini Models\tWeekly Limit Remaining\t84%\t2026-12-26T23:16:41Z\nGemini Models\tFive Hour Limit Remaining\t91%\t2026-12-21T18:53:00Z\n"}`)
	p := newLocalQuotaProber(
		func() (string, map[string]string) {
			return "agy", map[string]string{"agy": "/tmp/agy-home", "claude": "/tmp/claude-home"}
		},
		func(ctx context.Context, agyBin, homeDir string) ([]byte, error) {
			return sample, nil
		},
		func() { changes.Add(1) },
	)
	p.now = func() time.Time { return time.UnixMilli(1797868800000) }
	p.refresh(context.Background())
	if changes.Load() != 1 {
		t.Fatalf("changes=%d, want 1", changes.Load())
	}
	beat := p.Beat()
	if len(beat) != 1 || beat[0].Profile != "default" || *beat[0].RemainingPct != 84 {
		t.Fatalf("unexpected beat: %+v", beat)
	}
	// Repeating identical probe must not spuriously notify again.
	p.refresh(context.Background())
	if changes.Load() != 1 {
		t.Fatalf("changes=%d after identical refresh, want 1", changes.Load())
	}
}
