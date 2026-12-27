package daemon

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/thinkseek/spawn-node/proto"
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
	p.accountProbe = nil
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

func TestParseAgyLoginStatusAccount(t *testing.T) {
	wantSum := sha256.Sum256([]byte("spawn-acct-fp-v1:agy:q1user@example.com"))
	wantFP := hex.EncodeToString(wantSum[:8])

	fp, label := parseAgyLoginStatusAccount([]byte("Signed in as Q1User@example.com (Google OAuth).\n"))
	if fp != wantFP || label != "q1***" {
		t.Fatalf("got (%q, %q), want (%q, %q)", fp, label, wantFP, "q1***")
	}
	if strings.Contains(label, "@") {
		t.Fatalf("label must not contain @: %q", label)
	}

	if _, lbl := parseAgyLoginStatusAccount([]byte("Signed in as a@example.com (Google OAuth).\n")); lbl != "a***" {
		t.Fatalf("single-char local part label=%q, want a***", lbl)
	}

	for _, raw := range []string{
		"Signed in as sk-foo@example.com (Google OAuth).\n",
		"Signed in as ya29abc@example.com (Google OAuth).\n",
		"Signed in as bearer1@example.com (Google OAuth).\n",
	} {
		sfp, slbl := parseAgyLoginStatusAccount([]byte(raw))
		if len(sfp) != 16 || slbl != "" {
			t.Fatalf("secret-prefix input %q => (%q, %q), want 16-hex fp and empty label", raw, sfp, slbl)
		}
	}

	for _, raw := range []string{"", "Not signed in.", "Signed in as not-an-email (Google OAuth)."} {
		ufp, ulbl := parseAgyLoginStatusAccount([]byte(raw))
		if ufp != "" || ulbl != "" {
			t.Fatalf("unsigned/invalid input %q => (%q, %q), want empty", raw, ufp, ulbl)
		}
	}
}

func TestLocalQuotaProberPropagatesAccountIdentityAndNotifiesChange(t *testing.T) {
	var changes atomic.Int32
	var calls atomic.Int32
	fp := "0123456789abcdef"
	label := "q1***"
	sample := []byte(`{"status":"SUCCESS","response":"Gemini Models\tWeekly Limit Remaining\t84%\t2026-12-26T23:16:41Z\nClaude and GPT models\tWeekly Limit Remaining\t50%\t2026-12-26T23:16:41Z\n"}`)
	p := newLocalQuotaProber(
		func() (string, map[string]string) {
			return "agy", map[string]string{"agy": "/tmp/agy-home"}
		},
		func(ctx context.Context, agyBin, homeDir string) ([]byte, error) {
			return sample, nil
		},
		func() { changes.Add(1) },
	)
	p.accountProbe = func(ctx context.Context, agyBin, homeDir string) (string, string) {
		calls.Add(1)
		return fp, label
	}
	p.now = func() time.Time { return time.UnixMilli(1797868800000) }
	p.refresh(context.Background())
	if calls.Load() != 1 {
		t.Fatalf("accountProbe calls=%d, want 1 per profile", calls.Load())
	}
	beat := p.Beat()
	if len(beat) != 2 {
		t.Fatalf("got %d beats, want 2", len(beat))
	}
	if err := proto.ValidateLocalQuotas(beat); err != nil {
		t.Fatalf("ValidateLocalQuotas: %v", err)
	}
	for _, b := range beat {
		if b.AccountFP != fp || b.AccountLabel != label {
			t.Fatalf("unexpected account identity on %s: (%q, %q)", b.Family, b.AccountFP, b.AccountLabel)
		}
	}
	if changes.Load() != 1 {
		t.Fatalf("changes=%d, want 1", changes.Load())
	}
	// Changing account identity must trigger change notification.
	fp = "fedcba9876543210"
	p.refresh(context.Background())
	if changes.Load() != 2 {
		t.Fatalf("changes=%d after fp change, want 2", changes.Load())
	}
	// Changing label alone must also trigger change notification.
	label = "k2***"
	p.refresh(context.Background())
	if changes.Load() != 3 {
		t.Fatalf("changes=%d after label change, want 3", changes.Load())
	}
}
