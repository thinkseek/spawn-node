package executor

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/thinkseek/spawn-node/heartbeat"
	"github.com/thinkseek/spawn-node/internal/testrepo"
	"github.com/thinkseek/spawn-node/proto"
)

// The gate gets the argv of section 9.2 and a cleared environment: the
// node's own variables (TMPDIR in the slot, CARGO_HOME = cargo-homes/<R>,
// SPAWN_GATE_PG_BIN as configured, the verdict path, MIN_FREE_GB 8) plus
// the grant's allowed env, and nothing of the daemon's.
func TestGateArgvAndEnvironment(t *testing.T) {
	h := newHarness(t)
	os.Setenv("SPAWN_NODE_DAEMON_ONLY", "leak")
	defer os.Unsetenv("SPAWN_NODE_DAEMON_ONLY")
	// A registry the node holds (as if synced), and a web_lock with
	// node_modules: both bound into the job.
	r := strings.Repeat("a", 64)
	w := strings.Repeat("b", 64)
	os.MkdirAll(filepath.Join(h.syncer.RegistryDir(r), "registry"), 0o755)
	os.MkdirAll(filepath.Join(h.syncer.WebDir(w), "node_modules", "left-pad"), 0o755)
	script := `#!/bin/sh
echo "argv: $*"
env | sort
ls c/web/node_modules
exit 0
`
	ctl := h.controller(fakeGate{}, map[string]testrepo.File{"scripts/rsi/gate.sh": {Body: script, Exec: true}})
	g := h.grant(1, ctl, 60, func(g *proto.Grant) {
		g.Requires["registry"], g.Requires["web_lock"] = r, w
		sc := "007-x"
		in := strings.Replace(string(g.Inputs), `"scenario":null`, `"scenario":"`+sc+`"`, 1)
		g.Inputs = []byte(in)
	})
	j, err := h.exec.Start(g, h.dir(g))
	if err != nil {
		t.Fatal(err)
	}
	h.wait(j.(*Job))
	_, log := h.read(g)
	slot := filepath.Join(h.exec.cfg.WorkRoot, "w", "g00")
	for _, want := range []string{
		"argv: r.git " + h.repo.Base + " " + h.repo.Candidate + " c/rsi/scenarios 007-x\n",
		"TMPDIR=" + slot + "/t\n",
		"SPAWN_GATE_VERDICT=" + slot + "/o/verdict\n",
		"CARGO_HOME=" + h.syncer.RegistryDir(r) + "\n",
		"SPAWN_GATE_PG_BIN=/data00/spawn-toolchain/bin\n",
		"SPAWN_GATE_MIN_FREE_GB=8\n",
		"SPAWN_GATE_JOBS=8\n",
		"LANG=C.UTF-8\n",
		"left-pad\n",
	} {
		if !strings.Contains(log, want) {
			t.Errorf("log lacks %q:\n%s", want, log)
		}
	}
	if strings.Contains(log, "SPAWN_NODE_DAEMON_ONLY") {
		t.Error("the daemon's environment leaked into the gate")
	}
}

// Refusals before anything starts: a kind this node does not run, a
// charge that does not fit the local budget (the second lock).
func TestLocalRefusals(t *testing.T) {
	h := newHarness(t)
	ctl := h.controller(fakeGate{}, nil)
	g := h.grant(1, ctl, 60, func(g *proto.Grant) { g.Kind = "build" })
	if _, err := h.exec.Start(g, h.dir(g)); !errors.Is(err, heartbeat.ErrRefused) {
		t.Fatalf("build: %v", err)
	}
	var held []*Job
	for i := uint64(1); i <= 3; i++ { // 65536 MB budget: three 20 480 MB gates fit
		g := h.grant(10+i, h.controller(fakeGate{SleepS: 30}, nil), 60, nil)
		j, err := h.exec.Start(g, h.dir(g))
		if err != nil {
			t.Fatalf("gate %d: %v", i, err)
		}
		held = append(held, j.(*Job))
	}
	g = h.grant(20, ctl, 60, nil)
	if _, err := h.exec.Start(g, h.dir(g)); !errors.Is(err, heartbeat.ErrRefused) {
		t.Fatalf("fourth gate: %v", err)
	}
	for _, j := range held {
		j.Cancel("fenced")
	}
	for _, j := range held {
		h.wait(j)
	}
	if h.exec.cfg.Budget.Free() != 65536 {
		t.Fatalf("budget not refunded: %d", h.exec.cfg.Budget.Free())
	}
}

// F4: a free-space floor over the tmpfs cap would make every gate exit 5;
// the node refuses to start it.
func TestFloorOverCap(t *testing.T) {
	h := newHarness(t)
	g := h.grant(1, h.controller(fakeGate{}, nil), 60, func(g *proto.Grant) { g.Env["SPAWN_GATE_MIN_FREE_GB"] = "17" })
	j, err := h.exec.Start(g, h.dir(g))
	if err != nil {
		t.Fatal(err)
	}
	h.wait(j.(*Job))
	if meta, _ := h.read(g); !strings.Contains(meta, `"wrapper_error":"floor_over_cap"`) {
		t.Fatal(meta)
	}
}
