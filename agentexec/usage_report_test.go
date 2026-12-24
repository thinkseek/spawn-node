package agentexec

import (
	"strings"
	"testing"
	"time"

	"github.com/thinkseek/spawn-node/proto"
	"github.com/thinkseek/spawn-node/result"
)

const reportNow = int64(1_765_000_000_000)

func reportJob(engine string, r2 *r2) *Job {
	j := &Job{
		e:  &Executor{cfg: Config{Now: func() time.Time { return time.UnixMilli(reportNow) }}},
		g:  &proto.Grant{Kind: proto.JobKindAgent, Attempt: 3},
		in: proto.AgentGrantInputs{Engine: engine, Model: "claude-opus-5-5"},
	}
	j.r2 = r2
	return j
}

func TestUsageReportNamesTheSourceAndWhyUsageIsMissing(t *testing.T) {
	for _, tc := range []struct {
		name       string
		engine     string
		r2         *r2
		failed     bool
		wantSource string
		wantReason string
	}{
		{"agy without a transcript dir", "agy", &r2{}, false, proto.UsageReportUnavailable, proto.UsageReportNoNativeUsage},
		{"agy read and sent usage", "agy", &r2{agyHome: "/h", usageLines: 2, reportedModel: "gemini-4-neon"}, false, proto.UsageReportNativeSession, ""},
		{"agy read nothing", "agy", &r2{agyHome: "/h"}, false, proto.UsageReportUnavailable, proto.UsageReportTranscriptEmpty},
		{"agy usage not delivered", "agy", &r2{agyHome: "/h", usageLines: 1}, true, proto.UsageReportUnavailable, proto.UsageReportNotDelivered},
		{"agy unreadable", "agy", &r2{agyHome: "/h"}, true, proto.UsageReportUnavailable, proto.UsageReportTranscriptUnreadable},
		{"claude without a transcript dir", "claude", &r2{}, false, proto.UsageReportUnavailable, proto.UsageReportNoNativeUsage},
		{"claude read and sent usage", "claude", &r2{configDir: "/h/.claude", usageLines: 4, reportedModel: "claude-opus-5-5"}, false, proto.UsageReportNativeSession, ""},
		{"claude read nothing", "claude", &r2{configDir: "/h/.claude"}, false, proto.UsageReportUnavailable, proto.UsageReportTranscriptEmpty},
		{"claude usage not delivered", "claude", &r2{configDir: "/h/.claude", usageLines: 2}, true, proto.UsageReportUnavailable, proto.UsageReportNotDelivered},
		{"claude unreadable", "claude", &r2{configDir: "/h/.claude"}, true, proto.UsageReportUnavailable, proto.UsageReportTranscriptUnreadable},
		{"no engine ran", "agy", &r2{quotaS: "1800", quotaTrusted: true}, false, proto.UsageReportUnavailable, proto.UsageReportNoEngine},
	} {
		t.Run(tc.name, func(t *testing.T) {
			j := reportJob(tc.engine, tc.r2)
			j.usageFailed = tc.failed
			r := j.usageReport(nil, "")
			if r.Source != tc.wantSource || r.Reason != tc.wantReason {
				t.Fatalf("source/reason %q/%q, want %q/%q", r.Source, r.Reason, tc.wantSource, tc.wantReason)
			}
			if r.Attempt != 3 || r.RequestedModel != "claude-opus-5-5" || r.SampledAtMs != reportNow {
				t.Fatalf("association fields %+v", r)
			}
			if err := r.Validate(); err != nil {
				t.Fatalf("report invalid: %v", err)
			}
			if tc.wantSource == proto.UsageReportNativeSession && r.ReportedModel == "" {
				t.Fatal("a native report must name the reported model")
			}
		})
	}
}

func TestUsageReportKeepsTheFourFaultCategoriesApart(t *testing.T) {
	one := 1
	for _, tc := range []struct {
		name      string
		keep      *keepRunState
		quotaS    string
		trusted   bool
		exit      *int
		wrapErr   string
		wantFault string
		wantReset int64
	}{
		{"ordinary rate limit", &keepRunState{out: "rate_limited", retryAfter: 120, retryTrusted: true}, "", false, &one, "", proto.FaultRateLimited, 0},
		{"explicit exhaustion with a trusted reset", &keepRunState{out: "quota_exhausted", retryAfter: 3600, retryTrusted: true}, "", false, &one, "", proto.FaultQuotaExhausted, reportNow + 3600_000},
		{"exhaustion with only a default wait", &keepRunState{out: "quota_exhausted", retryAfter: 1800}, "", false, &one, "", proto.FaultQuotaExhausted, 0},
		{"credential refused", &keepRunState{out: "auth_broken"}, "", false, &one, "", proto.FaultAuthFailure, 0},
		{"unexplained exit", nil, "", false, &one, "", proto.FaultUnknownExit, 0},
		{"measured success", nil, "", false, nil, "", "", 0},
		{"route exhausted before the engine", nil, "1800", true, nil, "", proto.FaultQuotaExhausted, reportNow + 1800_000},
		{"route exhausted, untrusted wait", nil, "1800", false, nil, "", proto.FaultQuotaExhausted, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r2 := &r2{quotaS: tc.quotaS, quotaTrusted: tc.trusted, keep: tc.keep}
			j := reportJob("agy", r2)
			r := j.usageReport(tc.exit, tc.wrapErr)
			if r.Fault != tc.wantFault || r.QuotaResetAtMs != tc.wantReset {
				t.Fatalf("fault/reset %q/%d, want %q/%d", r.Fault, r.QuotaResetAtMs, tc.wantFault, tc.wantReset)
			}
			if r.QuotaResetAtMs != 0 && r.QuotaResetAtMs <= r.SampledAtMs {
				t.Fatal("a reset time is not after the sample")
			}
		})
	}
}

func TestUsageReportPoolIdentityIsAnEntryIdNotACredential(t *testing.T) {
	j := reportJob("claude", &r2{configDir: "/h/.claude", usageLines: 1,
		keep: &keepRunState{lease: &KeepLease{EntryID: "claude-main"}}})
	got := j.usageReport(nil, "").Account
	if !strings.HasPrefix(got, "keep:") || len(got) != len("keep:")+16 {
		t.Fatalf("account %q is not a redacted pool identity", got)
	}
	if strings.Contains(got, "claude") {
		t.Fatalf("account %q leaks the entry id", got)
	}
	again := reportJob("claude", &r2{configDir: "/h/.claude", usageLines: 1,
		keep: &keepRunState{lease: &KeepLease{EntryID: "claude-main"}}})
	if again.usageReport(nil, "").Account != got {
		t.Fatal("the pool identity is not stable")
	}
	if redactPoolEntry("") != "" {
		t.Fatal("no pool must stay empty")
	}
	for _, bad := range []string{"sk-ant-api03-secret", "keep:xyz"} {
		r := j.usageReport(nil, "")
		r.Account = bad
		if err := r.Validate(); err == nil {
			t.Fatalf("accepted %q as a pool identity", bad)
		}
	}
}

func TestModelNameSanitizationAndResultEnvAttribution(t *testing.T) {
	for _, good := range []string{
		"claude-opus-5-5",
		"gemini-pro-orchestrator-neon",
		"passthrough/accounts/fireworks/routers/deepseek-v4p1-flash-1214-ultrafast",
		"claude-3-5-sonnet@20241022",
		"qwen:latest",
	} {
		if got := modelName(good); got != good {
			t.Errorf("modelName(%q) = %q, want %q", good, got, good)
		}
	}
	for _, bad := range []string{
		"", "unknown", "UNKNOWN", "/etc/passwd", "a/../b", "model with space",
		"sk-ant-api03-secretvalue1234567890", strings.Repeat("a", 129),
	} {
		if got := modelName(bad); got != "" {
			t.Errorf("modelName(%q) = %q, want empty", bad, got)
		}
	}

	resDir := t.TempDir()
	zero := 0
	j := &Job{
		e: &Executor{cfg: Config{
			Host:        "n252",
			Node:        "n252",
			Tier:        "tmpfs-bwrap",
			MaxLogBytes: 1 << 20,
			Now:         func() time.Time { return time.UnixMilli(reportNow) },
			Logf:        func(string, ...any) {},
		}},
		g:       &proto.Grant{V: 1, Kind: proto.JobKindAgent, JobID: "agent-attr-1", LeaseEpoch: 1, Attempt: 1},
		in:      proto.AgentGrantInputs{Engine: "agy", Model: "gemini-pro-orchestrator-neon"},
		dir:     resDir,
		started: time.UnixMilli(reportNow - 5000),
		r2:      &r2{agyHome: "/h", usageLines: 2, reportedModel: "gemini-pro-orchestrator-neon"},
	}
	j.finishResult(&zero, result.WrapQuotaExhausted, nil)
	meta, err := result.ReadMeta(resDir)
	if err != nil {
		t.Fatalf("ReadMeta: %v", err)
	}
	if meta.Env == nil || meta.Env.Engine != "agy" ||
		meta.Env.RequestedModel != "gemini-pro-orchestrator-neon" ||
		meta.Env.ReportedModel != "gemini-pro-orchestrator-neon" ||
		meta.Env.UsageSource != proto.UsageReportNativeSession ||
		meta.Env.UsageReason != "" {
		t.Fatalf("unexpected meta.Env: %+v", meta.Env)
	}
}
