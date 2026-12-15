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

func TestGuardianBeatWireAndOmission(t *testing.T) {
	pid := uint32(4242)
	gb := &proto.GuardianBeat{
		Enabled: true, State: proto.GuardianStateLive, AgentID: "agent_guardian_n1",
		SessionID: "session_guardian_n1", TerminalLocal: "t9", Engine: "claude",
		Model: "opus", PID: &pid, Activity: "待命", UpdatedAtMs: 1795600000000,
	}
	var saw atomic.Bool
	h := newHarness(t, opts{cfg: func(c *Config) {
		c.GuardianReport = func() *proto.GuardianBeat { return gb }
	}})
	h.gw.OnBeat = func(_ proto.Envelope, hb proto.Heartbeat, raw []byte) fakegw.Reply {
		if hb.Guardian != nil && hb.Guardian.State == proto.GuardianStateLive && hb.Guardian.TerminalLocal == "t9" && hb.Guardian.PID != nil && *hb.Guardian.PID == 4242 {
			saw.Store(true)
		}
		if !strings.Contains(string(raw), `"guardian"`) {
			t.Errorf("beat missing guardian json key: %s", raw)
		}
		return h.gw.Ack(proto.Ack{NextBeatMs: 1000, LeaseTTLS: 90})
	}
	if out := h.loop.cycle(context.Background(), proto.EdgeBoot); out.kind != beatOK || !saw.Load() {
		t.Fatalf("guardian beat cycle = %+v saw=%v", out, saw.Load())
	}

	hNil := newHarness(t, opts{})
	hNil.gw.OnBeat = func(_ proto.Envelope, hb proto.Heartbeat, raw []byte) fakegw.Reply {
		if hb.Guardian != nil || strings.Contains(string(raw), `"guardian"`) {
			t.Errorf("nil GuardianReport must omit guardian: %s", raw)
		}
		return hNil.gw.Ack(proto.Ack{NextBeatMs: 1000, LeaseTTLS: 90})
	}
	if out := hNil.loop.cycle(context.Background(), proto.EdgeBoot); out.kind != beatOK {
		t.Fatalf("nil guardian cycle = %+v", out)
	}
}
