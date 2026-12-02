package daemon

import (
	"bytes"
	"context"
	"fmt"
	"maps"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/thinkseek/spawn-node/agentexec"
	"github.com/thinkseek/spawn-node/internal/fakehost"
	"github.com/thinkseek/spawn-node/internal/hostmem"
	"github.com/thinkseek/spawn-node/internal/readiness"
	"github.com/thinkseek/spawn-node/proto"
)

const budgetSentinel = "SENTINEL-r5rd"

// readyBudgetConfig adds pools to head (a config object missing its
// closing brace): k named by budgetSentinel and one padded by pad bytes.
func readyBudgetConfig(head string, k, pad int) string {
	var caps strings.Builder
	caps.WriteString(`{"gate_sandbox":2`)
	for i := range k {
		fmt.Fprintf(&caps, `,"pool_%s_%03d":1`, budgetSentinel, i)
	}
	fmt.Fprintf(&caps, `,"pool_%s_pad%s":1}`, budgetSentinel, strings.Repeat("x", pad))
	return head + `,"capacities_total":` + caps.String() + `}`
}

// straddle finds pools (k, pad) for head whose spec, staged exactly as
// Reload stages it, fits the next beat while the node is ready but not
// once it reports unready; it returns them with the candidate config.
func straddle(t *testing.T, d *Node, head string, unready []proto.UnreadyReason) (k, pad int, c *Config, pools proto.Pools) {
	t.Helper()
	probe := filepath.Join(t.TempDir(), "probe.json")
	fits := func(k, pad int, rs []proto.UnreadyReason) bool {
		writeConfig(t, probe, readyBudgetConfig(head, k, pad))
		var err error
		if c, err = LoadConfig(probe); err != nil {
			t.Fatal(err)
		}
		base, err := BaseSpec(d.enrolled, c)
		if err != nil {
			t.Fatal(err)
		}
		eff, _ := d.reprobe(context.Background(), base, c, d.jailVersion)
		sp := eff.WithHolds(d.Syncer.Holds())
		body, err := sp.Marshal()
		if err != nil {
			t.Fatal(err)
		}
		pools = sp.Pools()
		return d.Loop.BeatFits(body, pools, rs)
	}
	for k = 0; fits(k+1, 0, nil); k++ {
		if k > 200 {
			t.Fatal("setup: 200 pools still fit a heartbeat")
		}
	}
	for pad = 0; fits(k, pad, unready); pad++ {
		if pad > 200 {
			t.Fatalf("setup: %v never tips the beat over 4 KiB", unready)
		}
	}
	if !fits(k, pad, nil) {
		t.Fatalf("setup: %d pools padded %d do not fit even while ready", k, pad)
	}
	return k, pad, c, pools
}

// liveState is what a failed reload must leave as it was.
type liveState struct {
	cfg            *Config
	floors         readiness.Floors
	quotas         map[string]int64
	dirs, gcDirs   []string
	capMB, minFree int64
	spec           []byte
	pools          proto.Pools
	logAt          int
}

func live(n *node, d *Node) liveState {
	s := liveState{cfg: d.Config(), floors: d.Readiness.Floors(), quotas: d.gcPolicy().quotas,
		dirs: d.Readiness.WorkDirs(), gcDirs: d.gcPolicy().workDirs}
	s.capMB, s.minFree = d.Executor.Limits()
	s.spec, s.pools = d.Loop.SpecPools()
	n.logsMu.Lock()
	s.logAt = n.logs.Len()
	n.logsMu.Unlock()
	return s
}

// keptRunning checks a reload failed for the heartbeat budget left the
// node as it was before (was): config, limits, floors, quotas, node data,
// spec and pools; the readiness verdict stays ready and grants never
// pause; what it logged since carries none of values.
func keptRunning(t *testing.T, n *node, d *Node, was liveState, values ...string) {
	t.Helper()
	for deadline := time.Now().Add(400 * time.Millisecond); time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
		if s := d.Loop.Snapshot(); s.GrantsPaused || len(s.Unready) != 0 {
			t.Fatalf("grants paused %v, unready %v: a beat went over budget or a verdict moved", s.GrantsPaused, s.Unready)
		}
		now := live(n, d)
		if now.cfg != was.cfg || now.floors != was.floors || !maps.Equal(now.quotas, was.quotas) ||
			!slices.Equal(now.dirs, was.dirs) || !slices.Equal(now.gcDirs, was.gcDirs) ||
			now.capMB != was.capMB || now.minFree != was.minFree ||
			!bytes.Equal(now.spec, was.spec) || !reflect.DeepEqual(now.pools, was.pools) {
			t.Fatal("live state changed after the failed reload")
		}
	}
	n.logsMu.Lock()
	logs := n.logs.String()[was.logAt:]
	n.logsMu.Unlock()
	for _, v := range values {
		if strings.Contains(logs, v) {
			t.Fatalf("daemon log carries %q after the failed reload:\n%s", v, logs)
		}
	}
}

// A reload whose new pools fit the next heartbeat while the node is ready,
// but whose raised root floor makes the node unready ("/" is under it) so
// that the next beat, now carrying disk_low_root, passes 4 KiB, fails at
// commit having changed nothing: the live readiness verdict does not move,
// grants never pause, beats keep the old pools, no value is logged. The
// same pools without the raised floor then apply.
func TestReloadRefusesFloorsWhoseVerdictOverflowsBeat(t *testing.T) {
	g := startGateNode(t)
	const head = `{"sandbox":"direct-unsafe","holds":{"pg":"16"}`
	const raised = head + `,"root_min_free_gb":977` // "/" has 900 GiB available
	low := []proto.UnreadyReason{proto.UnreadyDiskLowRoot}
	k, pad, _, pools := straddle(t, g.d, head, low)
	writeConfig(t, g.path, readyBudgetConfig(raised, k, pad))
	c, err := LoadConfig(g.path)
	if err != nil {
		t.Fatal(err)
	}
	if got := g.d.Readiness.Preview(c.Floors(), g.d.Readiness.WorkDirs(), nil); !reflect.DeepEqual(got, low) {
		t.Fatalf("setup: the candidate verdict is %v, want %v", got, low)
	}
	was := live(g.node, g.d)
	beatsBefore := g.beatCount()
	res := g.d.Reload(context.Background(), g.path)
	if res.Event != EventReloadFailed || res.Reason != reasonBeatTooBig || g.d.ReloadStats() != (ReloadStats{Failed: 1}) {
		t.Fatalf("reload = %+v (stats %+v), want failed %q", res, g.d.ReloadStats(), reasonBeatTooBig)
	}
	keptRunning(t, g.node, g.d, was, budgetSentinel, "977.0 GiB", "=977", ":977", "readiness:")
	for _, hb := range g.beatsSince(beatsBefore, 3) {
		if len(hb.Capacities) != len(was.pools) || len(hb.UnreadyReasons) != 0 || hb.State == "draining" {
			t.Fatalf("a beat advertised %d pools (want %d), state %s, unready %v", len(hb.Capacities), len(was.pools), hb.State, hb.UnreadyReasons)
		}
	}

	// Control: the same pools, the floor left alone, apply and fit.
	writeConfig(t, g.path, readyBudgetConfig(head, k, pad))
	if res := g.d.Reload(context.Background(), g.path); res.Event != EventReloaded {
		t.Fatalf("control reload = %+v", res)
	}
	hb := g.waitBeat("a beat with the new pools", func(hb proto.Heartbeat) bool { return len(hb.Capacities) == len(pools) })
	if len(hb.UnreadyReasons) != 0 || g.d.Loop.Snapshot().GrantsPaused {
		t.Fatalf("control: unready %v, grants paused %v", hb.UnreadyReasons, g.d.Loop.Snapshot().GrantsPaused)
	}
	g.checkAllPosted(t)
}

// The candidate node data count too: a reload enabling agents adds the
// agent work volume, here under its floor, and the disk_low_workdir it
// would bring takes the next beat over 4 KiB: the reload fails, the agent
// executor is not routed and readiness keeps its node data. The same pools
// without agents then apply.
func TestReloadRefusesAgentVolumeWhoseVerdictOverflowsBeat(t *testing.T) {
	t.Setenv("TMPDIR", t.TempDir())
	n := newNode(t)
	agentDir := filepath.Join(t.TempDir(), "agent")
	n.host = fakehost.New(fmt.Sprintf("1 0 8:2 / / rw - ext4 /dev/sda2 rw\n2 1 8:16 / %s rw - xfs /dev/sdb rw\n3 1 8:32 / %s rw - xfs /dev/sdc rw\n", n.root, agentDir)).
		Size("/", 1<<40, 900*gib, 900*gib).
		Size(n.root, 1<<40, 500*gib, 500*gib).
		Size(agentDir, 100*gib, 10*gib, 10*gib). // under the 16 GiB work floor
		SetMemory(hostmem.Sample{TotalBytes: 64 * gib, AvailBytes: 48 * gib}, nil)
	path := filepath.Join(t.TempDir(), "node.json")
	head := `{"sandbox":"direct-unsafe","holds":{"pg":"16"},"agent_work_root":"` + agentDir + `"`
	writeConfig(t, path, head+`}`)
	n.cfg, _ = LoadConfig(path)
	d := n.startWith(func(o *Options) {
		o.ConfigPath = path
		o.ProbeHerdr = func(context.Context, string) agentexec.HerdrProbeResult {
			return agentexec.HerdrProbeResult{OK: true, Generation: 1, Version: "herdr-0.9.0"}
		}
		o.ProbeEngine = func(_ context.Context, engine, b string) agentexec.EngineProbeResult {
			return agentexec.EngineProbeResult{Engine: engine, OK: true, Binary: b, Version: engine + " 1.0"}
		}
	})
	agents := head + `,"agent_engines":{"claude":"/bin/sh"}`
	low := []proto.UnreadyReason{proto.UnreadyDiskLowWorkdir}
	k, pad, c, _ := straddle(t, d, agents, low)
	if got := d.Readiness.Preview(c.Floors(), append(slices.Clone(d.dataDirs), agentDir), nil); !reflect.DeepEqual(got, low) {
		t.Fatalf("setup: the candidate verdict is %v, want %v", got, low)
	}
	if got := d.Readiness.Preview(c.Floors(), d.Readiness.WorkDirs(), nil); len(got) != 0 {
		t.Fatalf("setup: the node data in force are low already (%v)", got)
	}
	writeConfig(t, path, readyBudgetConfig(agents, k, pad))
	was := live(n, d)
	res := d.Reload(context.Background(), path)
	if res.Event != EventReloadFailed || res.Reason != reasonBeatTooBig {
		t.Fatalf("reload = %+v, want failed %q", res, reasonBeatTooBig)
	}
	if d.agentRouted || slices.Contains(d.Readiness.WorkDirs(), agentDir) || slices.Contains(d.gcPolicy().workDirs, agentDir) {
		t.Fatal("the failed reload routed agents or added their volume")
	}
	keptRunning(t, n, d, was, budgetSentinel, agentDir, "readiness:")

	writeConfig(t, path, readyBudgetConfig(head, k, pad))
	if res := d.Reload(context.Background(), path); res.Event != EventReloaded {
		t.Fatalf("control reload = %+v", res)
	}
	if s := d.Loop.Snapshot(); s.GrantsPaused || len(s.Unready) != 0 {
		t.Fatalf("control: grants paused %v, unready %v", s.GrantsPaused, s.Unready)
	}
}
