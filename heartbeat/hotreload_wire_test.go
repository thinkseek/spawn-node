package heartbeat

import (
	"context"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/thinkseek/spawn-node/internal/fakegw"
	"github.com/thinkseek/spawn-node/proto"
)

// TestHotReloadWireBlock proves the beat loop carries the C2 hot_reload
// report and omits it when no reporter is wired.
func TestHotReloadWireBlock(t *testing.T) {
	state := &proto.HotReloadState{
		Phase:       proto.HotReloadPhaseAdopted,
		Adopted:     1,
		HandoverSeq: 2,
		Sessions:    []proto.HotReloadSessionRef{{JobID: "agent-adopt01", LeaseEpoch: 3, Cgroup: "hc"}},
	}
	var saw atomic.Bool
	h := newHarness(t, opts{
		cfg: func(c *Config) {
			c.HotReloadReport = func() *proto.HotReloadState { return state }
		},
	})
	h.gw.OnBeat = func(env proto.Envelope, hb proto.Heartbeat, raw []byte) fakegw.Reply {
		if hb.HotReload != nil && hb.HotReload.Phase == proto.HotReloadPhaseAdopted && hb.HotReload.Adopted == 1 {
			saw.Store(true)
		}
		if !strings.Contains(string(raw), `"hot_reload"`) {
			t.Errorf("raw beat missing hot_reload: %s", raw)
		}
		return h.gw.Ack(proto.Ack{NextBeatMs: 1000, LeaseTTLS: 90})
	}
	if out := h.loop.cycle(context.Background(), proto.EdgeBoot); out.kind != beatOK {
		t.Fatalf("cycle outcome kind=%d err=%v", out.kind, out.err)
	}
	if !saw.Load() {
		t.Fatal("decoded beat did not carry the hot_reload block")
	}
}

func TestHotReloadReportNilOmitsBlock(t *testing.T) {
	var saw atomic.Bool
	h := newHarness(t, opts{})
	h.gw.OnBeat = func(env proto.Envelope, hb proto.Heartbeat, raw []byte) fakegw.Reply {
		if hb.HotReload != nil {
			saw.Store(true)
		}
		if strings.Contains(string(raw), `"hot_reload"`) {
			t.Errorf("steady beat raw body contains hot_reload key: %s", raw)
		}
		return h.gw.Ack(proto.Ack{NextBeatMs: 1000, LeaseTTLS: 90})
	}
	if out := h.loop.cycle(context.Background(), proto.EdgeBoot); out.kind != beatOK {
		t.Fatalf("cycle outcome %+v", out)
	}
	if saw.Load() {
		t.Fatal("decoded beat unexpectedly carried hot_reload")
	}
}
