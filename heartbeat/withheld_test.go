package heartbeat

import (
	"sync/atomic"
	"testing"

	"github.com/thinkseek/spawn-node/leases"
	"github.com/thinkseek/spawn-node/proto"
)

// P1-1: a killed agent lease is gone from the leases while its agent's
// exit is unconfirmed (or never confirmed: withheld until restart); its
// slot is neither advertised free in the beat nor taken by a grant.
func TestWithheldSlotNeitherAdvertisedNorGranted(t *testing.T) {
	var withheld atomic.Int64
	var asked atomic.Int64
	h := newHarness(t, opts{cfg: func(c *Config) {
		c.Withheld = func(running []leases.Held) map[string]int64 {
			asked.Add(1)
			if n := withheld.Load(); n > 0 {
				return map[string]int64{"agent_claude": n}
			}
			return nil
		}
	}})
	spec := h.loop.Spec()
	h.loop.SetSpecPoolsTmpfs(spec, proto.Pools{{Name: "agent_claude", Free: 2, Total: 2}}, h.loop.TmpfsTotalMB())
	free := func() int64 {
		t.Helper()
		hb, _, ok := h.builtBeat()
		if !ok {
			t.Fatal("beat does not fit")
		}
		for _, p := range hb.Capacities {
			if p.Name == "agent_claude" {
				return p.Free
			}
		}
		t.Fatal("no agent_claude pool")
		return -1
	}
	if free() != 2 || !h.loop.fits(map[string]int64{"agent_claude": 2}) {
		t.Fatal("setup: both slots free")
	}
	withheld.Store(1)
	if got := free(); got != 1 {
		t.Fatalf("one slot withheld: free %d", got)
	}
	if h.loop.fits(map[string]int64{"agent_claude": 2}) || !h.loop.fits(map[string]int64{"agent_claude": 1}) {
		t.Fatal("fits ignores the withheld slot")
	}
	withheld.Store(2)
	if got := free(); got != 0 || h.loop.fits(map[string]int64{"agent_claude": 1}) {
		t.Fatalf("all withheld: free %d", got)
	}
	// Reload checks size the beat for the slot coming back.
	if !h.loop.BeatFits(spec, proto.Pools{{Name: "agent_claude", Free: 2, Total: 2}}, nil) {
		t.Fatal("BeatFits refused a small beat")
	}
	withheld.Store(0)
	if got := free(); got != 2 {
		t.Fatalf("released: free %d", got)
	}
	if asked.Load() == 0 {
		t.Fatal("Withheld never asked")
	}
}
