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
	gb := &proto.GuardianBeat{Enabled: true, State: proto.GuardianStateLive, AgentID: "agent_guardian_n1", SessionID: "session_guardian_n1", TerminalLocal: "t9", Engine: "claude", Model: "opus", PID: &pid, Activity: "待命", UpdatedAtMs: 1795600000000}
	for _, want := range []*proto.GuardianBeat{gb, nil} {
		var saw atomic.Bool
		h := newHarness(t, opts{cfg: func(c *Config) {
			if want != nil {
				c.GuardianReport = func() *proto.GuardianBeat { return want }
			}
		}})
		h.gw.OnBeat = func(_ proto.Envelope, hb proto.Heartbeat, raw []byte) fakegw.Reply {
			hasKey := strings.Contains(string(raw), `"guardian"`)
			if want != nil && hb.Guardian != nil && hb.Guardian.State == proto.GuardianStateLive && hb.Guardian.TerminalLocal == "t9" && hb.Guardian.PID != nil && *hb.Guardian.PID == 4242 && hasKey {
				saw.Store(true)
			} else if want == nil && hb.Guardian == nil && !hasKey {
				saw.Store(true)
			}
			return h.gw.Ack(proto.Ack{NextBeatMs: 1000, LeaseTTLS: 90})
		}
		if out := h.loop.cycle(context.Background(), proto.EdgeBoot); out.kind != beatOK || !saw.Load() {
			t.Fatalf("guardian=%v cycle=%+v saw=%v", want != nil, out, saw.Load())
		}
	}
}

func TestGateToolchainWireOfferWhileSelfDrainedAndPreservedOnTrim(t *testing.T) {
	const sha = "e0076ff19ecf8c98659784ca06346e84dbf2007f4be5e9eba61f8bb04a8085ec"
	wantBeat := &proto.GateToolchainBeat{
		Version: "v1", SHA256: sha, State: proto.GateToolchainStateFailed,
		Seq: 4, Reason: proto.GateToolchainReasonDriftDetected, Attempts: 1,
	}
	wantOffer := proto.GateToolchainOffer{
		Seq: 5, Version: "v2", URL: "https://example.test/v2.tar.gz", SHA256: sha, Size: 4096,
	}
	var gotOffer atomic.Pointer[proto.GateToolchainOffer]
	var sawBeat atomic.Bool

	h := newHarness(t, opts{cfg: func(c *Config) {
		// Self-draining due to gate_toolchain_unhealthy MUST STILL deliver Ack.GateToolchain!
		c.Readiness = func() []proto.UnreadyReason { return []proto.UnreadyReason{proto.UnreadyGateToolchainUnhealthy} }
		c.GateToolchainReport = func() *proto.GateToolchainBeat { return wantBeat }
		c.OnGateToolchainOffer = func(o proto.GateToolchainOffer) { gotOffer.Store(&o) }
		// Push the untrimmed beat over 4 KiB so beat trimming drops disks while preserving gate_toolchain.
		c.GuardianReport = func() *proto.GuardianBeat {
			return &proto.GuardianBeat{
				Enabled: true, State: proto.GuardianStateDegraded,
				Activity:  strings.Repeat("a", proto.MaxGuardianActivityChars),
				LastError: strings.Repeat("e", 500),
			}
		}
		c.WarmBases = func() []string {
			return []string{strings.Repeat("a", 40), strings.Repeat("b", 40), strings.Repeat("c", 40), strings.Repeat("d", 40)}
		}
		c.Storage = func() Storage {
			var ds []proto.Disk
			for i := range proto.MaxBeatDisks {
				ds = append(ds, proto.Disk{
					MountPoint: "/data-" + strings.Repeat("x", 240) + string(rune('a'+i)),
					FSType:     "ext4", Role: proto.DiskData, TotalBytes: 1 << 40, AvailBytes: 1 << 39, UsedPct: 50,
				})
			}
			return Storage{Disks: ds}
		}
	}})
	h.gw.OnBeat = func(_ proto.Envelope, hb proto.Heartbeat, raw []byte) fakegw.Reply {
		if hb.State == "draining" && len(hb.UnreadyReasons) == 1 && hb.UnreadyReasons[0] == proto.UnreadyGateToolchainUnhealthy &&
			hb.GateToolchain != nil && hb.GateToolchain.Reason == proto.GateToolchainReasonDriftDetected &&
			len(hb.Disks) == 0 && len(raw) <= proto.MaxHeartbeatBody {
			sawBeat.Store(true)
		}
		return h.gw.Ack(proto.Ack{NextBeatMs: 1000, LeaseTTLS: 90, GateToolchain: &wantOffer})
	}
	if out := h.loop.cycle(context.Background(), proto.EdgeBoot); out.kind != beatOK {
		t.Fatalf("cycle = %+v", out)
	}
	if !sawBeat.Load() {
		t.Fatal("trimmed self-draining beat lost gate_toolchain or unready_reasons")
	}
	if o := gotOffer.Load(); o == nil || *o != wantOffer {
		t.Fatalf("OnGateToolchainOffer got %+v, want %+v", o, wantOffer)
	}

	// Graceful shutdown drain MUST suppress OnGateToolchainOffer.
	gotOffer.Store(nil)
	h.loop.Drain("shutdown")
	if out := h.loop.cycle(context.Background(), proto.EdgeTimer); out.kind != beatOK {
		t.Fatalf("drain cycle = %+v", out)
	}
	if gotOffer.Load() != nil {
		t.Fatal("OnGateToolchainOffer must be suppressed during graceful shutdown drain")
	}
}
