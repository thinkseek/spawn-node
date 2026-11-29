package daemon

import (
	"context"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/thinkseek/spawn-node/proto"
)

// A reload that starts offering the gate while the gate executor lacks
// its programs counts the executor_missing reason those programs would
// bring (the node does not report it while the gate is not offered): when
// it takes the next beat over 4 KiB, the reload fails, the gate stays
// unoffered and nothing changes. The same pools once the programs are
// there apply and offer the gate.
func TestReloadOfferingGateCountsMissingPrograms(t *testing.T) {
	n := newNode(t)
	n.missing = []string{"bwrap"}
	path := filepath.Join(t.TempDir(), "node.json")
	const head = `{"sandbox":"direct-unsafe","holds":{"pg":"16"}`
	writeConfig(t, path, head+`,"capacities_total":{"gate_sandbox":0}}`)
	n.cfg, _ = LoadConfig(path)
	d := n.startWith(func(o *Options) { o.ConfigPath = path })
	if d.gateOffered.Load() {
		t.Fatal("setup: the gate is offered at boot")
	}
	if u := d.Readiness.Check(); len(u) != 0 {
		t.Fatalf("setup: unready (%v) while the gate is not offered", u)
	}
	missing := []proto.UnreadyReason{proto.UnreadyExecutorMissing}
	k, pad, c, _ := straddle(t, d, head, missing)
	if got := d.Readiness.Preview(c.Floors(), d.Readiness.WorkDirs(), n.missing); !reflect.DeepEqual(got, missing) {
		t.Fatalf("setup: the candidate verdict is %v, want %v", got, missing)
	}
	writeConfig(t, path, readyBudgetConfig(head, k, pad))
	was := live(n, d)
	res := d.Reload(context.Background(), path)
	if res.Event != EventReloadFailed || res.Reason != reasonBeatTooBig {
		t.Fatalf("reload = %+v, want failed %q", res, reasonBeatTooBig)
	}
	if d.gateOffered.Load() {
		t.Fatal("the failed reload offered the gate")
	}
	keptRunning(t, n, d, was, budgetSentinel, "bwrap", "readiness:")

	// Control: with its programs back, the same reload offers the gate.
	n.mu.Lock()
	n.missing = nil
	n.mu.Unlock()
	if res := d.Reload(context.Background(), path); res.Event != EventReloaded {
		t.Fatalf("control reload = %+v", res)
	}
	if s := d.Loop.Snapshot(); !d.gateOffered.Load() || s.GrantsPaused || len(s.Unready) != 0 {
		t.Fatalf("control: gate offered %v, grants paused %v, unready %v", d.gateOffered.Load(), s.GrantsPaused, s.Unready)
	}
}

// A reload changing no spec key (here only root_min_free_gb) is held to
// the heartbeat budget too, with the spec and pools in force: once those
// pools leave no room for the disk_low_root the raised floor would bring,
// the reload fails and nothing changes.
func TestReloadWithoutSpecKeyChecksBeatBudget(t *testing.T) {
	g := startGateNode(t)
	const head = `{"sandbox":"direct-unsafe","holds":{"pg":"16"}`
	const raised = head + `,"root_min_free_gb":977` // "/" has 900 GiB available
	low := []proto.UnreadyReason{proto.UnreadyDiskLowRoot}
	k, pad, _, pools := straddle(t, g.d, head, low)
	writeConfig(t, g.path, readyBudgetConfig(head, k, pad))
	if res := g.d.Reload(context.Background(), g.path); res.Event != EventReloaded {
		t.Fatalf("setup: reload of the pools = %+v", res)
	}
	if _, p := g.d.Loop.SpecPools(); !reflect.DeepEqual(p, pools) {
		t.Fatal("setup: the pools in force are not the calibrated ones")
	}

	writeConfig(t, g.path, readyBudgetConfig(raised, k, pad))
	next, err := LoadConfig(g.path)
	if err != nil {
		t.Fatal(err)
	}
	if keys := changedKeys(g.d.Config(), next); !reflect.DeepEqual(keys, []string{"root_min_free_gb"}) || specKeys["root_min_free_gb"] {
		t.Fatalf("setup: the reload changes %v, want only the non-spec key root_min_free_gb", keys)
	}
	was := live(g.node, g.d)
	beatsBefore := g.beatCount()
	res := g.d.Reload(context.Background(), g.path)
	if res.Event != EventReloadFailed || res.Reason != reasonBeatTooBig || g.d.ReloadStats() != (ReloadStats{Generation: 1, Reloaded: 1, Failed: 1}) {
		t.Fatalf("reload = %+v (stats %+v), want failed %q", res, g.d.ReloadStats(), reasonBeatTooBig)
	}
	keptRunning(t, g.node, g.d, was, budgetSentinel, "977.0 GiB", "=977", ":977", "readiness:")
	for _, hb := range g.beatsSince(beatsBefore, 3) {
		if len(hb.Capacities) != len(pools) || len(hb.UnreadyReasons) != 0 {
			t.Fatalf("a beat advertised %d pools (want %d), unready %v", len(hb.Capacities), len(pools), hb.UnreadyReasons)
		}
	}
	g.checkAllPosted(t)
}
