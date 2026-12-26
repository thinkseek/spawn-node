package heartbeat

import (
	"fmt"
	"sync/atomic"
	"testing"

	"github.com/thinkseek/spawn-node/proto"
)

// BeatFits answers what BuildBeat would, for pools not yet in force, and
// changes nothing: no readiness check, no pending power taken.
func TestBeatFitsAgreesWithBuildBeatWithoutEffects(t *testing.T) {
	var checks atomic.Int64
	h := newHarness(t, opts{script: `sleep 300`, cfg: func(c *Config) {
		c.Readiness = func() []proto.UnreadyReason { checks.Add(1); return nil }
	}})
	defer h.mgr.StopAll()
	spec := h.loop.Spec()
	sawFit, sawOver := false, false
	for _, n := range []int{0, 10, 40, 80, 120} {
		pools := proto.Pools{}
		for i := range n {
			pools = append(pools, proto.Pool{Name: fmt.Sprintf("pool_%04d_padding", i), Free: 1, Total: 1})
		}
		before := checks.Load()
		fits := h.loop.BeatFits(spec, pools, nil)
		if checks.Load() != before {
			t.Fatalf("%d pools: BeatFits ran a readiness check", n)
		}
		h.loop.SetSpecPools(spec, pools)
		_, built, err := h.loop.BuildBeat(proto.EdgeCompleted)
		if err != nil || built != fits {
			t.Fatalf("%d pools: BeatFits %v, BuildBeat fits %v (%v)", n, fits, built, err)
		}
		sawFit, sawOver = sawFit || fits, sawOver || !fits
	}
	if !sawFit || !sawOver {
		t.Fatalf("the sweep never crossed the 4 KiB budget (fit %v, over %v)", sawFit, sawOver)
	}
}

func TestGuardianCandidatesTrimmedBeforeDisksAndQuotas(t *testing.T) {
	p := 50
	h := newHarness(t, opts{script: `sleep 300`, cfg: func(c *Config) {
		c.GuardianReport = func() *proto.GuardianBeat {
			cands := make([]string, 0, 8)
			for i := range 8 {
				cands = append(cands, fmt.Sprintf("claude/model-padding-%02d-%090d", i, i))
			}
			return &proto.GuardianBeat{
				Enabled: true, State: proto.GuardianStateLive, Mode: proto.GuardianModeResident,
				Engine: "claude", Model: "model-a", PoolSize: 8, HealthyCandidates: 8, Candidates: cands,
			}
		}
		c.LocalQuotasReport = func() []proto.LocalQuotaBeat {
			return []proto.LocalQuotaBeat{{Engine: "agy", Profile: "default", Family: "gemini", RemainingPct: &p, ProbedAtMs: 1795600000000}}
		}
	}})
	defer h.mgr.StopAll()
	pools := proto.Pools{}
	for i := range 48 {
		pools = append(pools, proto.Pool{Name: fmt.Sprintf("pool_pad_%03d_xxxxxxxxxxxxxxxxxxxx", i), Free: 1, Total: 1})
	}
	h.loop.SetSpecPools(h.loop.Spec(), pools)
	raw, fits, err := h.loop.BuildBeat(proto.EdgeTimer)
	if err != nil || !fits {
		t.Fatalf("BuildBeat = (fits=%v, err=%v), len=%d", fits, err, len(raw))
	}
	got, err := proto.ParseHeartbeat(raw)
	if err != nil {
		t.Fatalf("ParseHeartbeat: %v", err)
	}
	if got.Guardian == nil || len(got.Guardian.Candidates) != 0 || got.Guardian.PoolSize != 8 {
		t.Fatalf("expected guardian.candidates trimmed while keeping pool_size=8, got %+v", got.Guardian)
	}
	if len(got.LocalQuotas) != 1 {
		t.Fatalf("guardian.candidates must be trimmed before local_quotas, got %+v", got.LocalQuotas)
	}
}
