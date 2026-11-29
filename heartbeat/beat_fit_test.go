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
