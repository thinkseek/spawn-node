package agentexec

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/thinkseek/spawn-node/proto"
	"github.com/thinkseek/spawn-node/result"
)

func intPtr(v int) *int       { return &v }
func int64Ptr(v int64) *int64 { return &v }

func TestSelectEngineHomeBalancesAndPrioritizesExpiringQuota(t *testing.T) {
	now := time.Date(2027, 1, 2, 8, 0, 0, 0, time.UTC)
	resetSoon := now.Add(12 * time.Hour).UnixMilli()
	resetMid := now.Add(72 * time.Hour).UnixMilli()
	resetFar := now.Add(168 * time.Hour).UnixMilli()

	quotas := []proto.LocalQuotaBeat{
		{Engine: "agy", Profile: "default", Family: "gemini", FiveHourPct: intPtr(50), WeeklyPct: intPtr(86), WeeklyResetAtMs: int64Ptr(resetFar)},
		{Engine: "agy", Profile: "t3-ano", Family: "gemini", FiveHourPct: intPtr(84), WeeklyPct: intPtr(81), WeeklyResetAtMs: int64Ptr(resetMid)},
		{Engine: "agy", Profile: "t3-q12", Family: "gemini", FiveHourPct: intPtr(87), WeeklyPct: intPtr(90), WeeklyResetAtMs: int64Ptr(resetSoon)},
		{Engine: "agy", Profile: "default", Family: "claude_gpt", FiveHourPct: intPtr(100), WeeklyPct: intPtr(50), WeeklyResetAtMs: int64Ptr(now.Add(8 * time.Hour).UnixMilli())},
		{Engine: "agy", Profile: "t3-ano", Family: "claude_gpt", FiveHourPct: intPtr(100), WeeklyPct: intPtr(100)},
		{Engine: "agy", Profile: "t3-q12", Family: "claude_gpt", FiveHourPct: intPtr(100), WeeklyPct: intPtr(100)},
	}

	ex, err := New(Config{
		WorkRoot:    t.TempDir(),
		Now:         func() time.Time { return now },
		LocalQuotas: func() []proto.LocalQuotaBeat { return quotas },
		EngineHomes: map[string]string{
			"agy":        "/homes/kw",
			"agy:t3-ano": "/homes/ano",
			"agy:t3-q12": "/homes/q12",
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer ex.Close()

	// 1. Gemini with 0 active jobs picks soonest-expiring weekly quota (t3-q12, 12h left).
	hk, h, _, _ := ex.selectEngineHome("agy", "gemini-4-neon-high", "")
	if hk != "agy:t3-q12" || h != "/homes/q12" {
		t.Fatalf("first gemini pick = (%q, %q), want (agy:t3-q12, /homes/q12)", hk, h)
	}

	// Simulate 1 active job on t3-q12 -> next gemini job spreads to t3-ano (next soonest reset).
	ex.mu.Lock()
	ex.live[proto.JobEpoch{JobID: "j1", LeaseEpoch: 1}] = &Job{r2: &r2{homeKey: "agy:t3-q12"}}
	ex.mu.Unlock()
	hk, _, _, _ = ex.selectEngineHome("agy", "gemini-4-neon-high", "")
	if hk != "agy:t3-ano" {
		t.Fatalf("second gemini pick = %q, want agy:t3-ano", hk)
	}

	// Simulate 1 active job on t3-ano -> third spreads to default (kw).
	ex.mu.Lock()
	ex.live[proto.JobEpoch{JobID: "j2", LeaseEpoch: 1}] = &Job{r2: &r2{homeKey: "agy:t3-ano"}}
	ex.mu.Unlock()
	hk, _, _, _ = ex.selectEngineHome("agy", "gemini-4-neon-high", "")
	if hk != "agy" {
		t.Fatalf("third gemini pick = %q, want agy", hk)
	}

	// 2. Claude/GPT family picks default (kw) first because its claude_gpt weekly resets in 8h
	//    even when default has 0 active jobs vs t3-q12/t3-ano having 1 active job.
	hk, _, _, _ = ex.selectEngineHome("agy", "claude-opus-5-5-high", "")
	if hk != "agy" {
		t.Fatalf("claude_gpt pick = %q, want agy (kw expiring in 8h)", hk)
	}

	// 3. Family-isolated fault cooldown: cooling (agy, gemini) shifts gemini off default
	//    without blocking (agy, claude_gpt).
	ex.mu.Lock()
	delete(ex.live, proto.JobEpoch{JobID: "j1", LeaseEpoch: 1})
	delete(ex.live, proto.JobEpoch{JobID: "j2", LeaseEpoch: 1})
	ex.mu.Unlock()
	ex.noteHomeFault("agy:t3-q12", "agy", "gemini-4-neon-high", "quota_exhausted", 900)
	hk, _, _, _ = ex.selectEngineHome("agy", "gemini-4-neon-high", "")
	if hk != "agy:t3-ano" {
		t.Fatalf("gemini after t3-q12 cooldown = %q, want agy:t3-ano", hk)
	}
	// Named execution profile remains strictly pinned and fail-closed.
	hk, h, _, _ = ex.selectEngineHome("agy", "gemini-4-neon-high", "t3-q12")
	if hk != "agy:t3-q12" || h != "/homes/q12" {
		t.Fatalf("explicit profile pin = (%q, %q), want (agy:t3-q12, /homes/q12)", hk, h)
	}
	hk, h, _, _ = ex.selectEngineHome("agy", "gemini-4-neon-high", "missing")
	if hk != "agy:missing" || h != "" {
		t.Fatalf("missing explicit profile must fail closed, got (%q, %q)", hk, h)
	}
}

func TestDirectEngineZeroExitQuotaClassifiedAndCoolsHome(t *testing.T) {
	srv := startFakeKeepServer(t)
	ex := newKeepExec(t, srv, &scriptHerdr{}, "agy", "", nil)
	ex.UpdateEngineHomes(map[string]string{
		"agy":      "/homes/a",
		"agy:t3-b": "/homes/b",
	}, nil)

	base := strings.Repeat("a", 40)
	jobDir, resultDir := t.TempDir(), t.TempDir()
	outDir := OutDir(jobDir)
	mustOK(t, os.MkdirAll(outDir, 0o700))
	zero := 0
	hb, err := json.Marshal(Handoff{Base: base, Head: base, BundleSHA256: proto.EmptySHA256Hex, EngineExit: &zero})
	mustOK(t, err)
	mustOK(t, os.WriteFile(filepath.Join(outDir, HandoffFile), hb, 0o600))

	j := &Job{
		e: ex, g: newKeepOneshotGrant("zero-exit-quota", "agy"),
		in: proto.AgentGrantInputs{
			Engine:    "agy",
			Model:     "gemini-pro-orchestrator-neon",
			Workspace: &proto.AgentWorkspace{Base: base},
		},
		ctx:              context.Background(),
		dir:              resultDir,
		r2:               &r2{dir: jobDir, homeKey: "agy", unattended: true},
		logBuf:           boundedTailBuffer{max: 16 << 10},
		agentReturnReady: true,
	}
	j.appendLog("⚠ Individual quota reached for gemini. Resets in 13m.")
	code := 0
	j.finishResult(&code, "", nil)

	raw, err := os.ReadFile(filepath.Join(resultDir, "meta.json"))
	mustOK(t, err)
	var m result.Meta
	mustOK(t, json.Unmarshal(raw, &m))
	if m.WrapperError != result.WrapQuotaExhausted || m.AgentReturn != nil {
		t.Fatalf("zero-exit quota must classify as quota_exhausted with nil return, got wrap=%q ret=%+v", m.WrapperError, m.AgentReturn)
	}
	// The cooled default home must now be skipped in favor of agy:t3-b for gemini.
	hk, _, _, _ := ex.selectEngineHome("agy", "gemini-pro-orchestrator-neon", "")
	if hk != "agy:t3-b" {
		t.Fatalf("next gemini job after zero-exit quota on default = %q, want agy:t3-b", hk)
	}
	// Claude/GPT on the same account remains uncooled.
	hk, _, _, _ = ex.selectEngineHome("agy", "claude-opus-5-5-high", "")
	if hk != "agy" {
		t.Fatalf("claude_gpt on same account should stay uncooled, got %q", hk)
	}
	t.Run("upstream_429_available_again", func(t *testing.T) {
		msg := "API Error: Request rejected (429) · upstream account quota usage limit has been reached; an account becomes available again at 12:48 UTC (in 3h56m)"
		out, retryS, trusted := classifyKeepError(msg, nil)
		if out != "quota_exhausted" || retryS != 3*3600+56*60 || !trusted {
			t.Fatalf("classifyKeepError = (%q, %d, %v), want (quota_exhausted, %d, true)", out, retryS, trusted, 3*3600+56*60)
		}
		out2, _, _ := classifyKeepError("API Error: Request rejected (429)", nil)
		if out2 != "rate_limited" {
			t.Fatalf("bare Request rejected (429) = %q, want rate_limited", out2)
		}
	})
}
