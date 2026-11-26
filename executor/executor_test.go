package executor

import (
	"encoding/json"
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
echo "script: $0"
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
		"script: " + filepath.Join(slot, "c", "scripts", "rsi", "gate.sh") + "\n",
		"argv: " + filepath.Join(slot, "r.git") + " " + h.repo.Base + " " + h.repo.Candidate + " " + filepath.Join(slot, "c", "rsi", "scenarios") + " " + filepath.Join(slot, "c", "rsi", "scenarios", "007-x") + "\n",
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

// scripts/rsi/gate.sh refuses relative scenarios/scenario paths with
// "scenario path is not absolute"; verify both scenario=null and a named
// scenario receive absolute paths inside the slot directory, and malformed
// scenario names are rejected before launching.
func TestGateAbsoluteScenarioPathsAndValidation(t *testing.T) {
	h := newHarness(t)
	stub := `#!/bin/sh
set -eu
for p in "$1" "$4" ${5:+"$5"}; do
	case "$p" in
	/*) ;;
	*) echo "relative path: $p" >&2; exit 99 ;;
	esac
done
test -d "$1"
test -d "$4"
if [ "$#" -ge 5 ]; then
	echo "scenario: $5"
fi
printf '{"v":1,"verdict":"accepted","base":"%s","candidate":"%s"}\n' "$2" "$3" >"$SPAWN_GATE_VERDICT"
`
	ctl := h.controller(fakeGate{}, map[string]testrepo.File{"scripts/rsi/gate.sh": {Body: stub, Exec: true}})

	parseMeta := func(raw string) (exitCode *int, verdict, wrapperErr string) {
		var m struct {
			ExitCode     *int    `json:"exit_code"`
			VerdictRaw   *string `json:"verdict_raw"`
			WrapperError string  `json:"wrapper_error"`
		}
		if err := json.Unmarshal([]byte(raw), &m); err != nil {
			t.Fatalf("unmarshal meta %s: %v", raw, err)
		}
		if m.VerdictRaw != nil {
			var v struct {
				Verdict string `json:"verdict"`
			}
			if err := json.Unmarshal([]byte(*m.VerdictRaw), &v); err != nil {
				t.Fatalf("unmarshal verdict_raw %q: %v", *m.VerdictRaw, err)
			}
			verdict = v.Verdict
		}
		return m.ExitCode, verdict, m.WrapperError
	}

	// 1. scenario=null passes gate.sh's leading-slash guard.
	gNull := h.grant(1, ctl, 60, nil)
	jNull, err := h.exec.Start(gNull, h.dir(gNull))
	if err != nil {
		t.Fatal(err)
	}
	h.wait(jNull.(*Job))
	metaNull, logNull := h.read(gNull)
	exitNull, verdictNull, wrapNull := parseMeta(metaNull)
	if exitNull == nil || *exitNull != 0 || verdictNull != "accepted" || wrapNull != "" {
		t.Fatalf("scenario=null failed: meta=%s log=%s", metaNull, logNull)
	}

	// 2. Named scenario resolves inside <slot>/c/rsi/scenarios/<name>.
	gNamed := h.grant(2, ctl, 60, func(g *proto.Grant) {
		g.Inputs = []byte(strings.Replace(string(g.Inputs), `"scenario":null`, `"scenario":"001.sh"`, 1))
	})
	jNamed, err := h.exec.Start(gNamed, h.dir(gNamed))
	if err != nil {
		t.Fatal(err)
	}
	h.wait(jNamed.(*Job))
	metaNamed, logNamed := h.read(gNamed)
	exitNamed, verdictNamed, wrapNamed := parseMeta(metaNamed)
	wantScenario := filepath.Join(h.exec.cfg.WorkRoot, "w", "g00", "c", "rsi", "scenarios", "001.sh")
	if exitNamed == nil || *exitNamed != 0 || verdictNamed != "accepted" || wrapNamed != "" || !strings.Contains(logNamed, "scenario: "+wantScenario+"\n") {
		t.Fatalf("scenario=001.sh failed: meta=%s log=%s", metaNamed, logNamed)
	}

	// 3. Empty, dot, flag-like or slash-containing scenario names fail validation.
	for i, bad := range []string{"", ".", "..", "-flag", "sub/001.sh"} {
		gBad := h.grant(uint64(3+i), ctl, 60, func(g *proto.Grant) {
			g.Inputs = []byte(strings.Replace(string(g.Inputs), `"scenario":null`, `"scenario":"`+bad+`"`, 1))
		})
		jBad, err := h.exec.Start(gBad, h.dir(gBad))
		if err != nil {
			t.Fatal(err)
		}
		h.wait(jBad.(*Job))
		metaBad, _ := h.read(gBad)
		if _, _, wrapBad := parseMeta(metaBad); wrapBad != "inputs_missing" {
			t.Fatalf("bad scenario %q: want inputs_missing, got %s", bad, metaBad)
		}
	}
}

// Defensive guard: even if WorkRoot is mutated to a relative path after New,
// prepare normalizes slotDir with filepath.Abs so gate.sh never receives
// relative paths.
func TestSlotDirAbsGuard(t *testing.T) {
	h := newHarness(t)
	stub := `#!/bin/sh
set -eu
for p in "$0" "$1" "$4" "$5" "$TMPDIR" "$SPAWN_GATE_VERDICT"; do
	case "$p" in
	/*) ;;
	*) echo "relative path: $p" >&2; exit 99 ;;
	esac
done
echo "script=$0"
echo "repo=$1"
echo "scenarios=$4"
echo "scenario=$5"
echo "tmpdir=$TMPDIR"
echo "verdict=$SPAWN_GATE_VERDICT"
printf '{"v":1,"verdict":"accepted","base":"%s","candidate":"%s"}\n' "$2" "$3" >"$SPAWN_GATE_VERDICT"
`
	ctl := h.controller(fakeGate{}, map[string]testrepo.File{"scripts/rsi/gate.sh": {Body: stub, Exec: true}})
	g := h.grant(1, ctl, 60, func(g *proto.Grant) {
		g.Inputs = []byte(strings.Replace(string(g.Inputs), `"scenario":null`, `"scenario":"001.sh"`, 1))
	})

	absWorkRoot := h.exec.cfg.WorkRoot
	t.Chdir(filepath.Dir(absWorkRoot))
	h.exec.cfg.WorkRoot = filepath.Base(absWorkRoot)
	if filepath.IsAbs(h.exec.cfg.WorkRoot) {
		t.Fatalf("expected relative WorkRoot, got %q", h.exec.cfg.WorkRoot)
	}
	wantWorkRoot, err := filepath.Abs(h.exec.cfg.WorkRoot)
	if err != nil {
		t.Fatal(err)
	}
	wantSlot := filepath.Join(wantWorkRoot, "w", "g00")

	j, err := h.exec.Start(g, h.dir(g))
	if err != nil {
		t.Fatal(err)
	}
	h.wait(j.(*Job))
	meta, log := h.read(g)
	if !strings.Contains(meta, `"exit_code":0`) || strings.Contains(meta, `"wrapper_error"`) {
		t.Fatalf("unexpected meta=%s\nlog=%s", meta, log)
	}
	for _, want := range []string{
		"script=" + filepath.Join(wantSlot, "c", "scripts", "rsi", "gate.sh") + "\n",
		"repo=" + filepath.Join(wantSlot, "r.git") + "\n",
		"scenarios=" + filepath.Join(wantSlot, "c", "rsi", "scenarios") + "\n",
		"scenario=" + filepath.Join(wantSlot, "c", "rsi", "scenarios", "001.sh") + "\n",
		"tmpdir=" + filepath.Join(wantSlot, "t") + "\n",
		"verdict=" + filepath.Join(wantSlot, "o", "verdict") + "\n",
	} {
		if !strings.Contains(log, want) {
			t.Errorf("log lacks %q:\n%s", want, log)
		}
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
