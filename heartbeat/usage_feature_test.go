package heartbeat

import (
	"context"
	"testing"

	"github.com/thinkseek/spawn-node/internal/fakegw"
	"github.com/thinkseek/spawn-node/proto"
)

// TestUsageReportCapabilityFollowsTheAnswer proves the loop reads the
// gateway's optional features map and drops it again when a rolled-back
// gateway stops advertising it: the node sends the usage-report extension
// only while the last signed answer advertises it.
func TestUsageReportCapabilityFollowsTheAnswer(t *testing.T) {
	advertise := true
	h := newHarness(t, opts{})
	h.gw.OnBeat = func(env proto.Envelope, hb proto.Heartbeat, raw []byte) fakegw.Reply {
		ack := proto.Ack{NextBeatMs: 1000, LeaseTTLS: 90}
		if advertise {
			ack.Features = map[string]int64{proto.UsageReportCapability: 1}
		}
		return h.gw.Ack(ack)
	}

	if out := h.loop.cycle(context.Background(), proto.EdgeBoot); out.kind != beatOK {
		t.Fatalf("cycle outcome kind=%d class=%v err=%v", out.kind, out.class, out.err)
	}
	if got := h.loop.Feature(proto.UsageReportCapability); got != 1 {
		t.Fatalf("advertised capability read as %d, want 1", got)
	}
	advertise = false
	if out := h.loop.cycle(context.Background(), proto.EdgeBoot); out.kind != beatOK {
		t.Fatalf("cycle outcome kind=%d class=%v err=%v", out.kind, out.class, out.err)
	}
	if got := h.loop.Feature(proto.UsageReportCapability); got != 0 {
		t.Fatalf("rolled-back gateway still reads %d", got)
	}
}
