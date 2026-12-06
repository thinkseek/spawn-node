package heartbeat

import (
	"context"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/thinkseek/spawn-node/internal/fakegw"
	"github.com/thinkseek/spawn-node/proto"
)

// TestUpgradeWireHooks proves the beat loop carries the manager's upgrade
// block in the request and hands a signed Ack's release offer to OnRelease
// after applyAck (spawn-node#26 wire contract).
func TestUpgradeWireHooks(t *testing.T) {
	report := &proto.Upgrade{Seq: 9, State: proto.UpgradeStateUpgrading, BuildSHA: "abcdef0"}
	offer := &proto.Release{
		Seq:      7,
		Tag:      "v0.1.7",
		BuildSHA: strings.Repeat("a", 40),
		Assets:   map[string]string{"linux/amd64": proto.AssetDigestPrefix + strings.Repeat("b", 64)},
	}

	var sawUpgrade atomic.Bool
	var released atomic.Pointer[proto.Release]

	h := newHarness(t, opts{
		cfg: func(c *Config) {
			c.UpgradeReport = func() *proto.Upgrade { return report }
			c.OnRelease = func(r *proto.Release) { released.Store(r) }
		},
	})
	h.gw.OnBeat = func(env proto.Envelope, hb proto.Heartbeat, raw []byte) fakegw.Reply {
		if hb.Upgrade != nil && hb.Upgrade.Seq == 9 && hb.Upgrade.State == proto.UpgradeStateUpgrading {
			sawUpgrade.Store(true)
		}
		return h.gw.Ack(proto.Ack{NextBeatMs: 1000, LeaseTTLS: 90, Release: offer})
	}

	if out := h.loop.cycle(context.Background(), proto.EdgeBoot); out.kind != beatOK {
		t.Fatalf("cycle outcome kind=%d class=%v err=%v", out.kind, out.class, out.err)
	}
	if !sawUpgrade.Load() {
		t.Fatal("the beat request did not carry the upgrade block")
	}
	got := released.Load()
	if got == nil {
		t.Fatal("OnRelease was not called with the Ack's release offer")
	}
	if got.Seq != 7 || got.Tag != "v0.1.7" || got.BuildSHA != offer.BuildSHA {
		t.Fatalf("OnRelease got %+v, want seq7 v0.1.7", got)
	}
	if got.Assets["linux/amd64"] != offer.Assets["linux/amd64"] {
		t.Fatalf("assets not forwarded: %+v", got.Assets)
	}
}

// TestUpgradeReportNilOmitsBlock ensures a loop without an upgrade reporter
// still builds a byte-compatible beat (no upgrade key).
func TestUpgradeReportNilOmitsBlock(t *testing.T) {
	var sawUpgrade atomic.Bool
	h := newHarness(t, opts{})
	h.gw.OnBeat = func(env proto.Envelope, hb proto.Heartbeat, raw []byte) fakegw.Reply {
		if hb.Upgrade != nil {
			sawUpgrade.Store(true)
		}
		if strings.Contains(string(raw), `"upgrade"`) {
			t.Errorf("steady beat raw body contains upgrade key: %s", raw)
		}
		return h.gw.Ack(proto.Ack{NextBeatMs: 1000, LeaseTTLS: 90})
	}
	if out := h.loop.cycle(context.Background(), proto.EdgeBoot); out.kind != beatOK {
		t.Fatalf("cycle outcome %+v", out)
	}
	if sawUpgrade.Load() {
		t.Fatal("decoded beat unexpectedly carried upgrade")
	}
}
