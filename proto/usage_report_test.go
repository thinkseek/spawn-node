package proto

import (
	"encoding/json"
	"testing"
)

func TestUsageReportBuildKeepsTheSixFieldUsageApart(t *testing.T) {
	r := UsageReport{
		Attempt:        2,
		Source:         UsageReportNativeSession,
		RequestedModel: "claude-opus-5-5",
		ReportedModel:  "claude-opus-5-5",
		Account:        "keep:0123456789abcdef",
		SampledAtMs:    1_765_000_000_000,
	}
	ev, err := BuildUsageReportEvent("b00tb00t1234", "t7", "claude", "nat-1", r)
	if err != nil {
		t.Fatal(err)
	}
	if want := "n:b00tb00t:t7:usage-report:2"; ev.SourceEventID != want {
		t.Fatalf("key %q, want %q", ev.SourceEventID, want)
	}
	if ev.Kind.Detail.EventKind != UsageReportEventKind {
		t.Fatalf("event kind %q", ev.Kind.Detail.EventKind)
	}
	if ev.Kind.Detail.Fidelity != "control_only" || len(ev.Kind.Detail.Origins) != 1 ||
		ev.Kind.Detail.Origins[0] != "spawn_control" {
		t.Fatalf("report must be control fidelity: %+v", ev.Kind.Detail)
	}
	var got UsageReport
	if err := json.Unmarshal(ev.Kind.Detail.Metadata, &got); err != nil {
		t.Fatal(err)
	}
	if got != r {
		t.Fatalf("metadata %+v, want %+v", got, r)
	}
}

func TestUsageReportRefusesUnsupportedOrUnboundedValues(t *testing.T) {
	for _, tc := range []struct {
		name string
		r    UsageReport
	}{
		{"unknown source", UsageReport{Source: "engine", Reason: "", SampledAtMs: 10}},
		{"unavailable without reason", UsageReport{Source: UsageReportUnavailable, SampledAtMs: 10}},
		{"native with reason", UsageReport{Source: UsageReportNativeSession, Reason: UsageReportTranscriptEmpty, SampledAtMs: 10}},
		{"unknown reason", UsageReport{Source: UsageReportUnavailable, Reason: "why", SampledAtMs: 10}},
		{"unknown fault", UsageReport{Source: UsageReportUnavailable, Reason: UsageReportNoNativeUsage, Fault: "boom", SampledAtMs: 10}},
		{"reset without quota", UsageReport{Source: UsageReportNativeSession, Fault: FaultRateLimited, QuotaResetAtMs: 20, SampledAtMs: 10}},
		{"reset not after sample", UsageReport{Source: UsageReportUnavailable, Reason: UsageReportNoNativeUsage, Fault: FaultQuotaExhausted, QuotaResetAtMs: 10, SampledAtMs: 10}},
		{"credential as account", UsageReport{Source: UsageReportNativeSession, Account: "sk-live/abc", SampledAtMs: 10}},
		{"entry id in plaintext", UsageReport{Source: UsageReportNativeSession, Account: "claude-main", SampledAtMs: 10}},
		{"control character", UsageReport{Source: UsageReportNativeSession, ReportedModel: "m\n", SampledAtMs: 10}},
		{"no sample", UsageReport{Source: UsageReportNativeSession}},
		{"negative attempt", UsageReport{Source: UsageReportNativeSession, Attempt: -1, SampledAtMs: 10}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := tc.r.Validate(); err == nil {
				t.Fatalf("accepted %+v", tc.r)
			}
		})
	}
}

func TestUsageReportQuotaResetSurvivesOnlyFromATrustedSource(t *testing.T) {
	r := UsageReport{
		Source:         UsageReportUnavailable,
		Reason:         UsageReportNoEngine,
		Fault:          FaultQuotaExhausted,
		QuotaResetAtMs: 1_765_000_003_600_000,
		SampledAtMs:    1_765_000_000_000,
	}
	if err := r.Validate(); err != nil {
		t.Fatal(err)
	}
	if _, err := BuildUsageReportEvent("b", "t1", "agy", "", r); err != nil {
		t.Fatal(err)
	}
}
