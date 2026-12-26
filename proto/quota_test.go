package proto

import (
	"strings"
	"testing"
)

func TestHeartbeatLocalQuotasOmittedWhenEmpty(t *testing.T) {
	hb := Heartbeat{
		V: 1, CellID: "c0", State: "idle", SpecSHA256: strings.Repeat("a", 64),
		Edge: EdgeTimer,
	}
	raw, err := hb.Marshal()
	if err != nil {
		t.Fatalf("Marshal: %v", err)
	}
	if strings.Contains(string(raw), "local_quotas") {
		t.Fatalf("empty local_quotas should be omitted: %s", raw)
	}
}

func TestHeartbeatLocalQuotasRoundTripAndValidation(t *testing.T) {
	rem, h5, wk := 84, 91, 84
	reset := int64(1798327001000)
	hb := Heartbeat{
		V: 1, CellID: "c0", State: "idle", SpecSHA256: strings.Repeat("b", 64),
		Edge: EdgeTimer,
		LocalQuotas: []LocalQuotaBeat{
			{
				Engine: "agy", Profile: "t3-ac0a3dfd", Family: "gemini",
				RemainingPct: &rem, FiveHourPct: &h5, WeeklyPct: &wk,
				ResetAtMs: &reset, ProbedAtMs: 1797868800000,
			},
			{
				Engine: "agy", Profile: "t3-ac0a3dfd", Family: "claude_gpt",
				Disabled: true, ResetAtMs: &reset, ProbedAtMs: 1797868800000,
			},
		},
	}
	raw, err := hb.Marshal()
	if err != nil {
		t.Fatalf("Marshal: %v", err)
	}
	got, err := ParseHeartbeat(raw)
	if err != nil {
		t.Fatalf("ParseHeartbeat: %v", err)
	}
	if len(got.LocalQuotas) != 2 || *got.LocalQuotas[0].RemainingPct != 84 || !got.LocalQuotas[1].Disabled {
		t.Fatalf("unexpected LocalQuotas: %+v", got.LocalQuotas)
	}

	badPct := 101
	if err := ValidateLocalQuotas([]LocalQuotaBeat{{
		Engine: "agy", Profile: "default", Family: "gemini", RemainingPct: &badPct, ProbedAtMs: 1,
	}}); err == nil {
		t.Fatal("expected pct > 100 to fail")
	}
	if err := ValidateLocalQuotas([]LocalQuotaBeat{{
		Engine: "unknown", Profile: "default", Family: "gemini", ProbedAtMs: 1,
	}}); err == nil {
		t.Fatal("expected unknown engine to fail")
	}
	if err := ValidateLocalQuotas([]LocalQuotaBeat{{
		Engine: "agy", Profile: "default", Family: "gemini", AccountFP: "NOTHEX", ProbedAtMs: 1,
	}}); err == nil {
		t.Fatal("expected bad account_fp to fail")
	}
	if err := ValidateLocalQuotas([]LocalQuotaBeat{{
		Engine: "agy", Profile: "default", Family: "gemini", AccountLabel: "q1@gmail.com", ProbedAtMs: 1,
	}}); err == nil {
		t.Fatal("expected email in account_label to fail")
	}
	if err := ValidateLocalQuotas([]LocalQuotaBeat{{
		Engine: "agy", Profile: "default", Family: "gemini",
		FiveHourResetAtMs: &reset, WeeklyResetAtMs: &reset,
		AccountFP: "0123456789abcdef", AccountLabel: "q1***", ProbedAtMs: 1,
	}}); err != nil {
		t.Fatalf("expected valid split resets & masked label: %v", err)
	}
}
