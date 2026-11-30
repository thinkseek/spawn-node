package daemon

import (
	"bytes"
	"context"
	"fmt"
	"maps"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/thinkseek/spawn-node/proto"
)

// A reload whose capacities fit the spec (< 64 KiB) but would make every
// heartbeat pass its 4 KiB budget fails at commit having changed nothing:
// the node keeps its pools, never pauses grants and keeps beating, and
// logs no value.
func TestReloadRefusesCapacitiesOverHeartbeatBudget(t *testing.T) {
	g := startGateNode(t)
	const sentinel = "SENTINEL-b4dg"
	var caps strings.Builder
	caps.WriteString(`{"gate_sandbox":2`)
	for i := range 120 {
		fmt.Fprintf(&caps, `,"pool_%s_%03d":1`, sentinel, i)
	}
	caps.WriteString(`}`)
	body := `{"sandbox":"direct-unsafe","holds":{"pg":"16"},"capacities_total":` + caps.String() +
		`,"labels":["linux","tier:tmpfs-bwrap","gen1"],"gate_cap_mb":20480,"work_min_free_gb":20}`

	// The setup is what it claims: the spec fits, its heartbeat would not,
	// while the pools in force do fit.
	probe := filepath.Join(t.TempDir(), "probe.json")
	writeConfig(t, probe, body)
	c, err := LoadConfig(probe)
	if err != nil {
		t.Fatal(err)
	}
	base, err := BaseSpec(g.d.enrolled, c)
	if err != nil {
		t.Fatal(err)
	}
	sp := base.WithHolds(g.d.Syncer.Holds())
	specBody, err := sp.Marshal()
	if err != nil || len(specBody) >= proto.MaxSpecBody {
		t.Fatalf("candidate spec: %d bytes, %v", len(specBody), err)
	}
	if g.d.Loop.BeatFits(specBody, sp.Pools(), nil) {
		t.Fatal("setup: the candidate heartbeat fits 4 KiB")
	}
	curSpec := g.d.Loop.Spec()
	g.d.baseMu.Lock()
	curPools := g.d.base.WithHolds(g.d.Syncer.Holds()).Pools()
	g.d.baseMu.Unlock()
	if !g.d.Loop.BeatFits(curSpec, curPools, nil) {
		t.Fatal("setup: the heartbeat in force does not fit")
	}

	before, floors, quotas := g.d.Config(), g.d.Readiness.Floors(), g.d.gcPolicy().quotas
	capMB, minFree := g.d.Executor.Limits()
	beatsBefore := g.beatCount()
	writeConfig(t, g.path, body)
	res := g.d.Reload(context.Background(), g.path)
	if res.Event != EventReloadFailed || res.Reason != reasonBeatTooBig {
		t.Fatalf("reload = %+v, want failed %q", res, reasonBeatTooBig)
	}
	c2, f2 := g.d.Executor.Limits()
	if g.d.Config() != before || c2 != capMB || f2 != minFree || g.d.Readiness.Floors() != floors ||
		!maps.Equal(g.d.gcPolicy().quotas, quotas) || g.d.ReloadStats() != (ReloadStats{Failed: 1}) {
		t.Fatalf("live state changed: cap %d floor %d floors %+v stats %+v", c2, f2, g.d.Readiness.Floors(), g.d.ReloadStats())
	}
	g.d.baseMu.Lock()
	nowPools := g.d.base.WithHolds(g.d.Syncer.Holds()).Pools()
	g.d.baseMu.Unlock()
	if !bytes.Equal(g.d.Loop.Spec(), curSpec) || len(nowPools) != len(curPools) {
		t.Fatal("the spec or pools in force changed")
	}
	// The node keeps beating with its old pools and never pauses grants.
	deadline := time.Now().Add(400 * time.Millisecond)
	for time.Now().Before(deadline) {
		if g.d.Loop.Snapshot().GrantsPaused {
			t.Fatal("grants paused: a heartbeat went over budget")
		}
		time.Sleep(10 * time.Millisecond)
	}
	for _, hb := range g.beatsSince(beatsBefore, 3) {
		if len(hb.Capacities) != len(curPools) {
			t.Fatalf("a beat advertised %d pools, want the %d in force", len(hb.Capacities), len(curPools))
		}
	}
	g.mu.Lock()
	for _, b := range g.specs {
		if bytes.Contains(b, []byte(sentinel)) {
			g.mu.Unlock()
			t.Fatal("the failed generation's spec was posted")
		}
	}
	g.mu.Unlock()
	g.checkAllPosted(t)
	g.logsMu.Lock()
	defer g.logsMu.Unlock()
	if strings.Contains(g.logs.String(), sentinel) {
		t.Fatal("daemon log carries a config value")
	}
}
