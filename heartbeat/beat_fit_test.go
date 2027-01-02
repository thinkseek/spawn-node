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
	p, cands := 50, make([]string, 8)
	for i := range cands {
		cands[i] = fmt.Sprintf("claude/model-padding-%02d-%090d", i, i)
	}
	h := newHarness(t, opts{script: `sleep 300`, cfg: func(c *Config) {
		c.GuardianReport = func() *proto.GuardianBeat {
			lines := []string{"line 1", "line 2"}
			return &proto.GuardianBeat{Enabled: true, State: proto.GuardianStateLive, Mode: proto.GuardianModeResident, Engine: "claude", Model: "model-a", PoolSize: 8, HealthyCandidates: 8, Candidates: cands, ScreenPreview: &lines}
		}
		c.LocalQuotasReport = func() []proto.LocalQuotaBeat {
			return []proto.LocalQuotaBeat{{Engine: "agy", Profile: "default", Family: "gemini", RemainingPct: &p, ProbedAtMs: 1795600000000}}
		}
	}})
	defer h.mgr.StopAll()
	pools := make(proto.Pools, 48)
	for i := range pools {
		pools[i] = proto.Pool{Name: fmt.Sprintf("pool_pad_%03d_xxxxxxxxxxxxxxxxxxxx", i), Free: 1, Total: 1}
	}
	h.loop.SetSpecPools(h.loop.Spec(), pools)
	raw, fits, err := h.loop.BuildBeat(proto.EdgeTimer)
	if err != nil || !fits {
		t.Fatalf("BuildBeat=(fits=%v err=%v len=%d)", fits, err, len(raw))
	}
	got, err := proto.ParseHeartbeat(raw)
	if err != nil || got.Guardian == nil || got.Guardian.ScreenPreview != nil || len(got.Guardian.Candidates) != 0 || got.Guardian.PoolSize != 8 || len(got.LocalQuotas) != 1 {
		t.Fatalf("trim order failed: err=%v g=%+v quotas=%+v", err, got.Guardian, got.LocalQuotas)
	}
}

func TestGuardianScreenPreviewTrimmedBeforeCandidates(t *testing.T) {
	preview := make([]string, proto.MaxScreenPreviewLines)
	for i := range preview {
		preview[i] = fmt.Sprintf("line-%d-%080d", i, i)
	}
	cands := []string{"claude/model-a", "agy/model-b"}
	h := newHarness(t, opts{script: `sleep 300`, cfg: func(c *Config) {
		c.GuardianReport = func() *proto.GuardianBeat {
			return &proto.GuardianBeat{Enabled: true, State: proto.GuardianStateLive, Mode: proto.GuardianModeResident, Engine: "claude", Model: "model-a", PoolSize: 2, HealthyCandidates: 2, Candidates: cands, ScreenPreview: &preview}
		}
	}})
	defer h.mgr.StopAll()
	crossed := false
	for n := 20; n <= 90; n++ {
		pools := make(proto.Pools, n)
		for i := range pools {
			pools[i] = proto.Pool{Name: fmt.Sprintf("pool_pad_%03d_xxxxxxxxxxxxxxxxxxxx", i), Free: 1, Total: 1}
		}
		h.loop.SetSpecPools(h.loop.Spec(), pools)
		raw, fits, err := h.loop.BuildBeat(proto.EdgeTimer)
		if err != nil || !fits {
			continue
		}
		got, err := proto.ParseHeartbeat(raw)
		if err != nil || got.Guardian == nil {
			t.Fatalf("n=%d: ParseHeartbeat err=%v g=%+v", n, err, got.Guardian)
		}
		if got.Guardian.ScreenPreview == nil && len(got.Guardian.Candidates) == len(cands) {
			crossed = true
			break
		}
	}
	if !crossed {
		t.Fatalf("never observed ScreenPreview trimmed before Candidates")
	}
}

func TestDisksAndWarmBasesTrimmedBeforeLocalQuotas(t *testing.T) {
	p := 72
	h := newHarness(t, opts{script: `sleep 300`, cfg: func(c *Config) {
		c.LocalQuotasReport = func() []proto.LocalQuotaBeat {
			return []proto.LocalQuotaBeat{
				{Engine: "agy", Profile: "default", Family: "gemini", RemainingPct: &p, ProbedAtMs: 1795600000000},
				{Engine: "agy", Profile: "t3-q12", Family: "claude_gpt", RemainingPct: &p, ProbedAtMs: 1795600000000},
			}
		}
		c.WarmBases = func() []string {
			return []string{
				"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
				"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
				"cccccccccccccccccccccccccccccccccccccccc",
				"dddddddddddddddddddddddddddddddddddddddd",
				"eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee",
				"ffffffffffffffffffffffffffffffffffffffff",
			}
		}
		c.Storage = func() Storage {
			return Storage{
				Disks: []proto.Disk{
					{MountPoint: "/data01", FSType: "ext4", Role: proto.DiskData, TotalBytes: 2 << 40, AvailBytes: 1 << 40, UsedPct: 50},
					{MountPoint: "/data00", FSType: "ext4", Role: proto.DiskData, TotalBytes: 2 << 40, AvailBytes: 1 << 40, UsedPct: 50},
					{MountPoint: "/", FSType: "ext4", Role: proto.DiskRoot, TotalBytes: 1 << 37, AvailBytes: 1 << 36, UsedPct: 50},
				},
			}
		}
	}})
	defer h.mgr.StopAll()
	crossed := false
	for n := 20; n <= 90; n++ {
		pools := make(proto.Pools, n)
		for i := range pools {
			pools[i] = proto.Pool{Name: fmt.Sprintf("pool_pad_%03d_xxxxxxxxxxxxxxxxxxxx", i), Free: 1, Total: 1}
		}
		h.loop.SetSpecPools(h.loop.Spec(), pools)
		raw, fits, err := h.loop.BuildBeat(proto.EdgeTimer)
		if err != nil || !fits {
			continue
		}
		got, err := proto.ParseHeartbeat(raw)
		if err != nil {
			t.Fatalf("n=%d: ParseHeartbeat err=%v", n, err)
		}
		if len(got.Disks) == 0 && len(got.LocalQuotas) == 2 {
			crossed = true
			break
		}
	}
	if !crossed {
		t.Fatalf("never observed Disks trimmed while preserving LocalQuotas")
	}
}
