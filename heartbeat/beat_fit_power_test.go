package heartbeat

import (
	"encoding/json"
	"fmt"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/thinkseek/spawn-node/power"
	"github.com/thinkseek/spawn-node/proto"
)

// queued is the power sample waiting for the next beat, if any.
func (l *Loop) queued() (*proto.PowerTelemetry, bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return power.Clone(l.pendingPower), l.hasPendingPower
}

// BeatFits weighs the power sample the next beat would send, a queued one
// before a fresh reading, and leaves it queued: when that sample tips the
// beat over 4 KiB it answers false, and when it fits the next real beat
// still sends (and takes) it.
func TestBeatFitsPeeksQueuedPower(t *testing.T) {
	small := &proto.PowerTelemetry{OnAC: true, Charging: true}
	pct, mins := uint8(proto.MaxBatteryPct), uint32(proto.MaxRemainingMins)
	sample := &proto.PowerTelemetry{BatteryPct: &pct, RemainingMins: &mins}
	var fresh atomic.Pointer[proto.PowerTelemetry]
	fresh.Store(small)
	h := newHarness(t, opts{script: `sleep 300`, cfg: func(c *Config) {
		c.Power = func() *proto.PowerTelemetry { return power.Clone(fresh.Load()) }
	}})
	defer h.mgr.StopAll()
	l := h.loop
	spec := l.Spec()
	poolsFor := func(pad int) proto.Pools {
		pools := proto.Pools{{Name: "pad" + strings.Repeat("x", pad), Free: 1, Total: 1}}
		for i := range 60 {
			pools = append(pools, proto.Pool{Name: fmt.Sprintf("pool_%04d", i), Free: 1, Total: 1})
		}
		return pools
	}
	queue := func() {
		l.mu.Lock()
		l.pendingPower, l.hasPendingPower = power.Clone(sample), true
		l.mu.Unlock()
	}
	stillQueued := func(when string) {
		t.Helper()
		if got, ok := l.queued(); !ok || !reflect.DeepEqual(got, sample) {
			t.Fatalf("%s: the queued sample is %+v (queued %v), want it intact", when, got, ok)
		}
	}
	// Calibrate: the padding at which the queued sample, but not a fresh
	// reading, takes the beat over 4 KiB.
	pad := -1
	for p := 0; p < 2000 && pad < 0; p++ {
		pools := poolsFor(p)
		queue()
		over := !l.BeatFits(spec, pools, nil)
		l.mu.Lock()
		l.hasPendingPower, l.pendingPower = false, nil
		l.mu.Unlock()
		if over {
			if !l.BeatFits(spec, pools, nil) {
				t.Fatalf("pad %d: the beat is over 4 KiB with a fresh reading too", p)
			}
			pad = p
		}
	}
	if pad < 1 {
		t.Fatalf("setup: the queued sample never tips the beat (pad %d)", pad)
	}

	// Over: false, and the sample stays queued for the next beat.
	queue()
	if l.BeatFits(spec, poolsFor(pad), nil) {
		t.Fatal("BeatFits ignored the queued power sample that takes the beat over 4 KiB")
	}
	stillQueued("over")
	// With nothing queued, the fresh reading is what counts.
	l.mu.Lock()
	l.hasPendingPower, l.pendingPower = false, nil
	l.mu.Unlock()
	fresh.Store(sample)
	if l.BeatFits(spec, poolsFor(pad), nil) {
		t.Fatal("BeatFits ignored the fresh power reading that takes the beat over 4 KiB")
	}
	fresh.Store(small)
	queue()

	// Fits: true, the sample intact, and the next real beat sends and takes it.
	if !l.BeatFits(spec, poolsFor(pad-1), nil) {
		t.Fatal("BeatFits refused a beat that fits with the queued sample")
	}
	stillQueued("fits")
	l.SetSpecPools(spec, poolsFor(pad-1))
	body, ok, err := l.BuildBeat(proto.EdgeCompleted)
	if err != nil || !ok {
		t.Fatalf("BuildBeat: ok %v, %v", ok, err)
	}
	var hb proto.Heartbeat
	if err := json.Unmarshal(body, &hb); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(hb.Power, sample) {
		t.Fatalf("the beat sent power %+v, want the queued %+v", hb.Power, sample)
	}
	if _, ok := l.queued(); ok {
		t.Fatal("the beat left its power sample queued")
	}
}
