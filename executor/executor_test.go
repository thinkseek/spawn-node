package executor

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/thinkseek/spawn-node/heartbeat"
	d6cas "github.com/thinkseek/spawn-node/internal/cas"
	"github.com/thinkseek/spawn-node/internal/hostdisk"
	"github.com/thinkseek/spawn-node/internal/testrepo"
	"github.com/thinkseek/spawn-node/proto"
	"github.com/thinkseek/spawn-node/result"
	"github.com/thinkseek/spawn-node/sandbox"
	"github.com/thinkseek/spawn-node/tiers"
	"github.com/thinkseek/spawn-node/watchdog"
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
	slot := filepath.Join(resolved(h.exec.cfg.WorkRoot), "w", "g00")
	for _, want := range []string{
		"script: " + filepath.Join(slot, "c", "scripts", "rsi", "gate.sh") + "\n",
		"argv: " + filepath.Join(slot, "r.git") + " " + h.repo.Base + " " + h.repo.Candidate + " " + filepath.Join(slot, "c", "rsi", "scenarios") + " " + filepath.Join(slot, "c", "rsi", "scenarios", "007-x") + "\n",
		"TMPDIR=" + slot + "/t\n",
		"HOME=" + slot + "/h\n",
		"XDG_CACHE_HOME=" + slot + "/h/.cache\n",
		"XDG_CONFIG_HOME=" + slot + "/h/.config\n",
		"XDG_STATE_HOME=" + slot + "/h/.state\n",
		"RUSTUP_HOME=" + filepath.Join(h.exec.cfg.Home, ".rustup") + "\n",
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

// Review round 11 (P1-3): the gate's HOME and XDG directories (where
// the controller keeps $XDG_CACHE_HOME/spawn/gate-base and gate-pg) are
// directories in its slot, made before it starts; RUSTUP_HOME and, with no
// registry, CARGO_HOME still name the host's toolchain under the node's
// home.
func TestGateHomeAndCachesInSlot(t *testing.T) {
	h := newHarness(t)
	script := `#!/bin/sh
set -eu
test -d "$HOME"
mkdir -p "$XDG_CACHE_HOME/spawn/gate-base" && echo cached > "$XDG_CACHE_HOME/spawn/gate-base/x"
echo "home: $HOME"
echo "cache: $XDG_CACHE_HOME"
echo "rustup: $RUSTUP_HOME"
echo "cargo: $CARGO_HOME"
exit 0
`
	ctl := h.controller(fakeGate{}, map[string]testrepo.File{"scripts/rsi/gate.sh": {Body: script, Exec: true}})
	g := h.grant(1, ctl, 60, nil)
	j, err := h.exec.Start(g, h.dir(g))
	if err != nil {
		t.Fatal(err)
	}
	h.wait(j.(*Job))
	meta, log := h.read(g)
	slot := filepath.Join(resolved(h.exec.cfg.WorkRoot), "w", "g00")
	for _, want := range []string{
		"home: " + slot + "/h\n",
		"cache: " + slot + "/h/.cache\n",
		"rustup: " + filepath.Join(h.exec.cfg.Home, ".rustup") + "\n",
		"cargo: " + filepath.Join(h.exec.cfg.Home, ".cargo") + "\n",
	} {
		if !strings.Contains(log, want) {
			t.Errorf("log lacks %q:\n%s\nmeta %s", want, log, meta)
		}
	}
	if !strings.Contains(meta, `"exit_code":0`) {
		t.Errorf("meta %s\nlog %s", meta, log)
	}
	if _, err := os.Stat(filepath.Join(h.exec.cfg.Home, ".cache")); !os.IsNotExist(err) {
		t.Errorf("the node's home got a cache: %v", err)
	}
}

// Review round 15 (P1-1a): a slot reached through a symlink (the work
// root an alias) is handed to the gate as it resolves: argv, HOME, TMPDIR
// and the verdict path name the real directory, never the alias.
func TestGateSlotHandedOutResolved(t *testing.T) {
	h := newHarness(t)
	real := resolved(h.exec.cfg.WorkRoot)
	alias := filepath.Join(t.TempDir(), "work-alias")
	if err := os.Symlink(real, alias); err != nil {
		t.Fatal(err)
	}
	h.exec.cfg.WorkRoot = alias
	spy := &planSpy{}
	h.exec.cfg.Launcher = spy
	ctl := h.controller(fakeGate{}, nil)
	g := h.grant(1, ctl, 60, nil)
	j, err := h.exec.Start(g, h.dir(g))
	if err != nil {
		t.Fatal(err)
	}
	h.wait(j.(*Job))
	spy.mu.Lock()
	plan := spy.plan
	spy.mu.Unlock()
	if plan == nil {
		t.Fatal("no plan")
	}
	slot := filepath.Join(real, "w", "g00")
	if plan.Slot != slot {
		t.Fatalf("plan slot %s, want %s", plan.Slot, slot)
	}
	all := strings.Join(append(append([]string(nil), plan.Argv...), plan.Env...), "\n")
	if strings.Contains(all, alias) {
		t.Errorf("the alias handed out: %s", all)
	}
	for _, want := range []string{"HOME=" + slot + "/h", "TMPDIR=" + slot + "/t", "SPAWN_GATE_VERDICT=" + slot + "/o/verdict", filepath.Join(slot, "r.git")} {
		if !strings.Contains(all, want) {
			t.Errorf("lacks %s: %s", want, all)
		}
	}
}

// Review round 15 (P2-3): a verdict file holding a NUL is reported as no
// verdict; the gate's exit status and its log are still carried.
func TestGateVerdictWithNULKeepsStatusAndLog(t *testing.T) {
	h := newHarness(t)
	script := `#!/bin/sh
echo "gate-log-line"
printf '{"v":1,"verdict":"accepted"}\000\n' >"$SPAWN_GATE_VERDICT"
exit 3
`
	ctl := h.controller(fakeGate{}, map[string]testrepo.File{"scripts/rsi/gate.sh": {Body: script, Exec: true}})
	g := h.grant(1, ctl, 60, nil)
	j, err := h.exec.Start(g, h.dir(g))
	if err != nil {
		t.Fatal(err)
	}
	h.wait(j.(*Job))
	meta, log := h.read(g)
	var m struct {
		ExitCode     *int    `json:"exit_code"`
		VerdictRaw   *string `json:"verdict_raw"`
		WrapperError string  `json:"wrapper_error"`
		LogBytes     int64   `json:"log_bytes"`
	}
	if err := json.Unmarshal([]byte(meta), &m); err != nil {
		t.Fatalf("meta %s: %v", meta, err)
	}
	if m.ExitCode == nil || *m.ExitCode != 3 || m.VerdictRaw != nil || m.WrapperError != "" || m.LogBytes == 0 {
		t.Errorf("meta %s", meta)
	}
	if !strings.Contains(log, "gate-log-line\n") {
		t.Errorf("log lost: %q", log)
	}
}

// Review round 16 (P2-4): a verdict of 64 KiB of control bytes (escaping
// past the 256 KiB metadata limit) is dropped; the gate's exit status and
// its log are still carried.
func TestGateControlByteVerdictKeepsStatusAndLog(t *testing.T) {
	h := newHarness(t)
	script := `#!/bin/sh
echo "gate-log-line"
head -c 65536 /dev/zero | tr '\000' '\001' >"$SPAWN_GATE_VERDICT"
exit 3
`
	ctl := h.controller(fakeGate{}, map[string]testrepo.File{"scripts/rsi/gate.sh": {Body: script, Exec: true}})
	g := h.grant(1, ctl, 60, nil)
	j, err := h.exec.Start(g, h.dir(g))
	if err != nil {
		t.Fatal(err)
	}
	h.wait(j.(*Job))
	meta, log := h.read(g)
	var m struct {
		ExitCode   *int    `json:"exit_code"`
		VerdictRaw *string `json:"verdict_raw"`
		LogBytes   int64   `json:"log_bytes"`
	}
	if err := json.Unmarshal([]byte(meta), &m); err != nil {
		t.Fatalf("meta %.300s: %v", meta, err)
	}
	if m.ExitCode == nil || *m.ExitCode != 3 || m.VerdictRaw != nil || m.LogBytes == 0 || !strings.Contains(log, "gate-log-line\n") {
		t.Errorf("meta %.300s log %q", meta, log)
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
	wantScenario := filepath.Join(resolved(h.exec.cfg.WorkRoot), "w", "g00", "c", "rsi", "scenarios", "001.sh")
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
	wantSlot := filepath.Join(resolved(wantWorkRoot), "w", "g00")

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

func TestL0BudgetUsesCeilingAndResolvedMount(t *testing.T) {
	for _, tc := range []struct {
		name              string
		capMB, costMB     int64
		chargeMB, mountMB int64
	}{
		{name: "smaller grant accepted above ceiling", capMB: 49152, costMB: 40960, chargeMB: 40960, mountMB: 36864},
		{name: "larger grant capped at ceiling", capMB: 49152, costMB: 53248, chargeMB: 53248, mountMB: 49152},
		{name: "small node ceiling enforced", capMB: 16384, costMB: 53248, chargeMB: 53248, mountMB: 16384},
		{name: "omitted cost uses cap plus headroom", capMB: 36864, chargeMB: 40960, mountMB: 36864},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newHarness(t)
			h.exec.SetLimits(tc.capMB, 0)
			ctl := h.controller(fakeGate{SleepS: 30}, nil)
			g := h.grant(1, ctl, 60, func(g *proto.Grant) {
				if tc.costMB == 0 {
					delete(g.Cost, "tmpfs_mb")
				} else {
					g.Cost["tmpfs_mb"] = tc.costMB
				}
			})
			charge, mount := resolveL0Budget(g, tc.capMB)
			if charge != tc.chargeMB || mount != tc.mountMB {
				t.Fatalf("resolveL0Budget = (%d, %d), want (%d, %d)", charge, mount, tc.chargeMB, tc.mountMB)
			}
			if got := h.exec.Charge(g); got != tc.chargeMB {
				t.Fatalf("Charge = %d, want %d", got, tc.chargeMB)
			}
			started, err := h.exec.Start(g, h.dir(g))
			if err != nil {
				t.Fatalf("valid grant refused: %v", err)
			}
			j := started.(*Job)
			if j.charge != tc.chargeMB {
				t.Errorf("job charge = %d, want %d", j.charge, tc.chargeMB)
			}
			backing, ok := j.backing.(Tmpfs)
			if !ok || backing.SizeMB != tc.mountMB {
				t.Errorf("job backing = %#v, want Tmpfs{SizeMB:%d}", j.backing, tc.mountMB)
			}
			if j.gateCapMB != tc.mountMB {
				t.Errorf("job floor cap = %d, want resolved mount %d", j.gateCapMB, tc.mountMB)
			}
			if got := h.exec.cfg.Budget.Used(); got != tc.chargeMB {
				t.Errorf("reserved = %d, want %d", got, tc.chargeMB)
			}
			j.Cancel("fenced")
			h.wait(j)
			if got := h.exec.cfg.Budget.Used(); got != 0 {
				t.Fatalf("reservation not released: %d", got)
			}
		})
	}
}

// F4: a free-space floor over the tmpfs cap would make every gate exit 5;
// the node refuses to start it.
func TestFloorOverCap(t *testing.T) {
	// 17 GiB over the 16 GiB cap; 2^54 GiB, whose *1024 wraps int64 to 0
	// and so once passed the check.
	for i, floor := range []string{"17", "18014398509481984"} {
		h := newHarness(t)
		g := h.grant(uint64(i+1), h.controller(fakeGate{}, nil), 60, func(g *proto.Grant) { g.Env["SPAWN_GATE_MIN_FREE_GB"] = floor })
		j, err := h.exec.Start(g, h.dir(g))
		if err != nil {
			t.Fatal(err)
		}
		h.wait(j.(*Job))
		if meta, _ := h.read(g); !strings.Contains(meta, `"wrapper_error":"floor_over_cap"`) {
			t.Fatalf("floor %s GiB: %s", floor, meta)
		}
	}
	for _, tc := range []struct {
		floor, capMB int64
		over         bool
	}{
		{16, 16384, false}, {17, 16384, true}, {16, 16383, true}, {0, 0, false},
		{36, 36864, false}, {37, 36864, true},
		{1 << 54, 16384, true}, {1<<63 - 1, 1<<63 - 1, true}, {1<<53 - 1, 1<<63 - 1, false}, {1 << 53, 1<<63 - 1, true},
	} {
		if got := FloorOverCap(tc.floor, tc.capMB); got != tc.over {
			t.Errorf("FloorOverCap(%d GiB, %d MiB) = %v, want %v", tc.floor, tc.capMB, got, tc.over)
		}
	}
}

func TestFloorOverCapUsesResolvedL0Mount(t *testing.T) {
	h := newHarness(t)
	h.exec.SetLimits(49152, 0)
	ctl := h.controller(fakeGate{}, nil)
	g := h.grant(1, ctl, 60, func(g *proto.Grant) {
		g.Cost["tmpfs_mb"] = 40960
		g.Env["SPAWN_GATE_MIN_FREE_GB"] = "37"
	})
	started, err := h.exec.Start(g, h.dir(g))
	if err != nil {
		t.Fatalf("grant below the node ceiling but with a valid resolved mount was refused: %v", err)
	}
	j := started.(*Job)
	if j.gateCapMB != 36864 {
		t.Fatalf("job floor cap = %d, want mounted tmpfs 36864", j.gateCapMB)
	}
	h.wait(j)
	if meta, _ := h.read(g); !strings.Contains(meta, `"wrapper_error":"floor_over_cap"`) {
		t.Fatalf("37 GiB floor did not use resolved 36 GiB mount: %s", meta)
	}
}

func buildTestControllerTree(t *testing.T, casDir string, files map[string]testrepo.File) d6cas.Digest {
	t.Helper()
	st, err := d6cas.Open(casDir)
	if err != nil {
		t.Fatalf("d6cas.Open: %v", err)
	}
	type node struct {
		dirs  map[string]*node
		files map[string]testrepo.File
	}
	root := &node{dirs: map[string]*node{}, files: map[string]testrepo.File{}}
	for p, f := range files {
		parts := strings.Split(p, "/")
		cur := root
		for _, dir := range parts[:len(parts)-1] {
			if cur.dirs[dir] == nil {
				cur.dirs[dir] = &node{dirs: map[string]*node{}, files: map[string]testrepo.File{}}
			}
			cur = cur.dirs[dir]
		}
		cur.files[parts[len(parts)-1]] = f
	}
	var writeNode func(*node) d6cas.Digest
	writeNode = func(n *node) d6cas.Digest {
		var entries []d6cas.TreeEntry
		for name, sub := range n.dirs {
			entries = append(entries, d6cas.NewDirEntry([]byte(name), writeNode(sub)))
		}
		names := make([]string, 0, len(n.files))
		for name := range n.files {
			names = append(names, name)
		}
		sort.Strings(names)
		for _, name := range names {
			f := n.files[name]
			b, err := st.PutBlob(d6cas.NSBlob, bytes.NewReader([]byte(f.Body)))
			if err != nil {
				t.Fatalf("PutBlob(%s): %v", name, err)
			}
			if f.Exec {
				entries = append(entries, d6cas.NewExecutableEntry([]byte(name), b.Digest, uint64(len(f.Body))))
			} else {
				entries = append(entries, d6cas.NewFileEntry([]byte(name), b.Digest, uint64(len(f.Body))))
			}
		}
		tree, err := d6cas.NewTree(entries)
		if err != nil {
			t.Fatalf("NewTree: %v", err)
		}
		td, err := st.PutTree(tree)
		if err != nil {
			t.Fatalf("PutTree: %v", err)
		}
		return td
	}
	return writeNode(root)
}

func TestGateShadowWithCASControllerTree(t *testing.T) {
	h := newHarness(t)
	files, err := testrepo.FixtureTree(fixtureDir, "rsi/scenarios")
	if err != nil {
		t.Fatal(err)
	}
	files["scripts/rsi/gate.sh"] = testrepo.File{
		Body: "#!/bin/sh\nset -eu\ntest -f c/web/pnpm-lock.yaml\ncase \"$0\" in /*) ;; *) exit 99 ;; esac\ncase \"$4\" in /*) ;; *) exit 99 ;; esac\nprintf '{\"v\":1,\"verdict\":\"accepted\",\"base\":\"%s\",\"candidate\":\"%s\"}\\n' \"$2\" \"$3\" >\"$SPAWN_GATE_VERDICT\"\n",
		Exec: true,
	}
	files["web/pnpm-lock.yaml"] = testrepo.File{Body: "lockfileVersion: '9.0'\n"}
	treeDigest := buildTestControllerTree(t, h.exec.cfg.Store.Root, files)

	makeTreeGrant := func(epoch uint64, treeStr, wantScenarios string) *proto.Grant {
		in, _ := json.Marshal(map[string]any{
			"repo":             "spawn",
			"base":             h.repo.Base,
			"candidate":        h.repo.Candidate,
			"controller":       controllerID,
			"controller_tree":  treeStr,
			"scenarios_sha256": wantScenarios,
			"scenario":         nil,
		})
		return &proto.Grant{
			V: 1, JobID: jobID, LeaseEpoch: epoch, Kind: "gate_shadow", Attempt: 1,
			Cost: map[string]int64{"gate_sandbox": 1, "tmpfs_mb": 20480}, TimeoutS: 60, Inputs: in,
			Env:          map[string]string{"SPAWN_GATE_JOBS": "8", "LANG": "C.UTF-8"},
			Requires:     map[string]string{"pg": "16"},
			ArtifactURLs: []proto.ArtifactURL{h.delta, h.baseline},
		}
	}

	g := makeTreeGrant(1, treeDigest.String(), goldenScenario)
	j, err := h.exec.Start(g, h.dir(g))
	if err != nil {
		t.Fatal(err)
	}
	h.wait(j.(*Job))
	meta, log := h.read(g)
	var decoded struct {
		ExitCode     *int    `json:"exit_code"`
		VerdictRaw   *string `json:"verdict_raw"`
		WrapperError string  `json:"wrapper_error"`
		Inputs       struct {
			ScenariosSHA256 string `json:"scenarios_sha256"`
		} `json:"inputs"`
	}
	if err := json.Unmarshal([]byte(meta), &decoded); err != nil {
		t.Fatalf("unmarshal meta %s: %v", meta, err)
	}
	if decoded.ExitCode == nil || *decoded.ExitCode != 0 || decoded.WrapperError != "" || decoded.VerdictRaw == nil || !strings.Contains(*decoded.VerdictRaw, "accepted") || decoded.Inputs.ScenariosSHA256 != goldenScenario {
		t.Fatalf("unexpected gate_shadow meta=%s log=%s", meta, log)
	}

	// Mismatched scenarios_sha256 fails closed cleanly.
	gMM := makeTreeGrant(2, treeDigest.String(), strings.Repeat("0", 64))
	jMM, err := h.exec.Start(gMM, h.dir(gMM))
	if err != nil {
		t.Fatal(err)
	}
	h.wait(jMM.(*Job))
	if mMM, _ := h.read(gMM); !strings.Contains(mMM, `"wrapper_error":"scenarios_mismatch"`) {
		t.Fatalf("expected scenarios_mismatch, got %s", mMM)
	}

	// Malformed controller_tree fails with inputs_missing.
	gBad := makeTreeGrant(3, "not-a-digest", goldenScenario)
	jBad, err := h.exec.Start(gBad, h.dir(gBad))
	if err != nil {
		t.Fatal(err)
	}
	h.wait(jBad.(*Job))
	if mBad, _ := h.read(gBad); !strings.Contains(mBad, `"wrapper_error":"inputs_missing"`) {
		t.Fatalf("expected inputs_missing, got %s", mBad)
	}
}

// A tmpfs charge whose bytes (charge << 20) would not fit int64 is
// refused before anything is reserved.
func TestChargeOverByteRangeRefused(t *testing.T) {
	h := newHarness(t)
	ctl := h.controller(fakeGate{}, nil)
	g := h.grant(1, ctl, 60, func(g *proto.Grant) { g.Cost["tmpfs_mb"] = proto.MaxTmpfsBudgetMB + 1 })
	if _, err := h.exec.Start(g, h.dir(g)); !errors.Is(err, heartbeat.ErrRefused) || !strings.Contains(err.Error(), "tmpfs_mb") {
		t.Fatalf("over-range charge: %v", err)
	}
	if h.exec.cfg.Budget.Used() != 0 {
		t.Fatalf("reserved %d MB for a refused grant", h.exec.cfg.Budget.Used())
	}
}

// planSpy is the Direct launcher, keeping the last plan it was given.
type planSpy struct {
	sandbox.Direct
	mu   sync.Mutex
	plan *sandbox.Plan
}

func (s *planSpy) Start(ctx context.Context, p *sandbox.Plan, stdout, stderr io.Writer) (*sandbox.Process, error) {
	s.mu.Lock()
	cp := *p
	s.plan = &cp
	s.mu.Unlock()
	return s.Direct.Start(ctx, p, stdout, stderr)
}

// Review rounds 12-13 (P1-1, P1-3): a gate's plan shields the node's
// home whole (keeping what the gate reads below it: its toolchain), and
// masks, as given and as they resolve, the home's credentials (a
// symlinked one at its target too), $XDG_CONFIG_HOME's herdr and gh,
// spawn-hc's socket directories, $XDG_RUNTIME_DIR, /run/user/<uid>, the
// temporary directories and every engine home the node reports (active
// and retired); the toolchain (RUSTUP_HOME, CARGO_HOME) is never masked.
func TestGatePlanMasksNodeCredentialsAndEngineHomes(t *testing.T) {
	h := newHarness(t)
	home, _ := filepath.EvalSymlinks(t.TempDir())
	elsewhere, _ := filepath.EvalSymlinks(t.TempDir())
	xdg := filepath.Join(home, "xdg")
	for _, d := range []string{".ssh", ".rustup", ".cargo/bin", ".cargo/registry", ".cargo/git", "xdg/herdr", "run"} {
		if err := os.MkdirAll(filepath.Join(home, d), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	claudeReal := filepath.Join(elsewhere, "claude-real")
	_ = os.MkdirAll(claudeReal, 0o700)
	if err := os.Symlink(claudeReal, filepath.Join(home, ".claude")); err != nil {
		t.Fatal(err)
	}
	active, retired := filepath.Join(elsewhere, "active"), filepath.Join(elsewhere, "retired")
	t.Setenv("XDG_CONFIG_HOME", xdg)
	t.Setenv("XDG_RUNTIME_DIR", filepath.Join(home, "run"))
	spy := &planSpy{}
	h.exec.cfg.Launcher, h.exec.cfg.Home = spy, home
	h.exec.cfg.HerdrSocket = filepath.Join(elsewhere, "hc", "herdr.sock")
	h.exec.cfg.ExtraMasks = func() []string { return []string{active, retired} }
	ctl := h.controller(fakeGate{}, nil)
	g := h.grant(1, ctl, 60, nil)
	j, err := h.exec.Start(g, h.dir(g))
	if err != nil {
		t.Fatal(err)
	}
	h.wait(j.(*Job))
	spy.mu.Lock()
	plan := spy.plan
	spy.mu.Unlock()
	if plan == nil {
		t.Fatal("no plan launched")
	}
	// Review round 14 (P1-1): the home and the temporary and runtime
	// directories are shielded (each as it resolves, a nested one left to
	// its parent); a slot below one is bound back. A directory that is a
	// kept path, or below one, cannot be shielded.
	covered := func(shields []string, p string) bool {
		return slices.ContainsFunc(shields, func(sh string) bool { return sandbox.WithinDir(sh, p) })
	}
	for _, p := range []string{home, filepath.Join(home, "run"), resolved(os.TempDir()), resolved("/tmp")} {
		if !covered(plan.Shields, p) {
			t.Errorf("%s not shielded: %v", p, plan.Shields)
		}
	}
	for i, a := range plan.Shields {
		for j, b := range plan.Shields {
			if i != j && sandbox.WithinDir(a, b) {
				t.Errorf("shield %s nested in %s", b, a)
			}
		}
	}
	if got := gateShields(shieldRoots(home, nil), filepath.Join(home, "w", "g00")); !covered(got, home) {
		t.Errorf("shields %v for a slot below the home", got)
	}
	if got := gateShields(shieldRoots(home, nil), home); slices.ContainsFunc(got, func(sh string) bool { return sandbox.WithinDir(home, sh) }) {
		t.Errorf("shields %v at or below the slot", got)
	}
	// Review round 17 (P1-1): credentials, spawn-hc's socket and its
	// directories and the engine homes are sensitive masks (no exception);
	// the temporary and runtime directories optional ones.
	for _, want := range []string{filepath.Join(home, ".ssh"), filepath.Join(home, ".netrc"), filepath.Join(home, ".git-credentials"),
		filepath.Join(home, ".claude"), claudeReal, filepath.Join(home, ".config", "gh"), filepath.Join(xdg, "herdr"),
		filepath.Join(xdg, "gh"), h.exec.cfg.HerdrSocket, filepath.Join(elsewhere, "hc"), filepath.Join(home, "run", "herdr-core"), active, retired} {
		if !slices.Contains(plan.SensitiveMasks, want) || slices.Contains(plan.OptionalMasks, want) {
			t.Errorf("not a sensitive mask: %s (sensitive %v)", want, plan.SensitiveMasks)
		}
	}
	for _, want := range []string{filepath.Join(home, "run"), "/run/user/" + strconv.Itoa(os.Getuid()), filepath.Clean(os.TempDir()), "/tmp"} {
		if !slices.Contains(plan.OptionalMasks, want) || slices.Contains(plan.SensitiveMasks, want) {
			t.Errorf("not an optional mask: %s (optional %v)", want, plan.OptionalMasks)
		}
	}
	for _, g := range []string{home, filepath.Join(home, ".cargo")} {
		if !slices.Contains(plan.Guarded, g) {
			t.Errorf("not guarded: %s (%v)", g, plan.Guarded)
		}
	}
	// Review round 14 (P1-3b): of ~/.cargo only bin, registry and git
	// are kept, never ~/.cargo itself (its credentials).
	for _, keep := range []string{filepath.Join(home, ".rustup"), filepath.Join(home, ".cargo", "bin"), filepath.Join(home, ".cargo", "registry"), filepath.Join(home, ".cargo", "git")} {
		if slices.Contains(plan.SensitiveMasks, keep) || slices.Contains(plan.OptionalMasks, keep) || !slices.Contains(plan.Keep, keep) {
			t.Errorf("the toolchain %s: masked or not kept (keep %v)", keep, plan.Keep)
		}
	}
	if slices.Contains(plan.Keep, filepath.Join(home, ".cargo")) {
		t.Errorf("~/.cargo kept whole: %v", plan.Keep)
	}
	// Review round 15 (P1-5): cargo's credentials are masked wherever they
	// resolve, should a kept subdirectory reach them.
	for _, c := range []string{filepath.Join(home, ".cargo", "credentials"), filepath.Join(home, ".cargo", "credentials.toml")} {
		if !slices.Contains(plan.SensitiveMasks, c) {
			t.Errorf("sensitive masks lack %s: %v", c, plan.SensitiveMasks)
		}
	}
	if plan.Clone == nil || !slices.Contains(plan.Keep, plan.Clone.Mirror) {
		t.Errorf("the mirror is not kept: %v", plan.Keep)
	}
	env := strings.Join(plan.Env, "\n")
	if !strings.Contains(env, "RUSTUP_HOME="+filepath.Join(home, ".rustup")) || !strings.Contains(env, "CARGO_HOME="+filepath.Join(home, ".cargo")) {
		t.Errorf("toolchain env: %s", env)
	}
	if err := plan.Validate(); err != nil {
		t.Fatal(err)
	}
}

// Review round 13 (P1-5): a gate is in flight from its start until its
// slot is released (its plan's masks are those of its start).
func TestGateInFlightUntilRelease(t *testing.T) {
	h := newHarness(t)
	var atRelease int
	h.exec.beforeRelease = func(*Job) { atRelease = h.exec.InFlight() }
	ctl := h.controller(fakeGate{}, map[string]testrepo.File{"scripts/rsi/gate.sh": {Body: "#!/bin/sh\nexit 0\n", Exec: true}})
	g := h.grant(1, ctl, 60, nil)
	j, err := h.exec.Start(g, h.dir(g))
	if err != nil {
		t.Fatal(err)
	}
	if n := h.exec.InFlight(); n != 1 {
		t.Fatalf("in flight after Start: %d", n)
	}
	h.wait(j.(*Job))
	if atRelease != 1 || h.exec.InFlight() != 0 {
		t.Fatalf("in flight at release %d, after %d", atRelease, h.exec.InFlight())
	}
}

// Review rounds 14-15 (P1-3b, P1-3c; P1-4, P1-5): CARGO_HOME outside the
// node's home is kept whole, inside it only bin, registry and git, each
// only when it resolves strictly below CARGO_HOME; SPAWN_GATE_PG_BIN
// ending in bin keeps its prefix whole unless the prefix is a system root
// or is or holds a shield root (as given or resolved): then only its bin,
// lib and share that exist and do not resolve to a shield root or above.
func TestGateKeepCargoAndPGPrefix(t *testing.T) {
	base := resolved(t.TempDir())
	mk := func(ps ...string) {
		for _, p := range ps {
			if err := os.MkdirAll(p, 0o700); err != nil {
				t.Fatal(err)
			}
		}
	}
	link := func(to, at string) {
		if err := os.Symlink(to, at); err != nil {
			t.Fatal(err)
		}
	}
	home, cargo, fakeTmp := filepath.Join(base, "home"), filepath.Join(base, "home", ".cargo"), filepath.Join(base, "tmp")
	mk(filepath.Join(cargo, "bin"), filepath.Join(cargo, "registry"), filepath.Join(cargo, "git"), fakeTmp)
	roots := []string{home, fakeTmp}
	plan := &sandbox.Plan{}
	has := func(k []string, want ...string) {
		t.Helper()
		for _, w := range want {
			if !slices.Contains(k, w) {
				t.Errorf("keep lacks %s: %v", w, k)
			}
		}
	}
	lacks := func(k []string, bad ...string) {
		t.Helper()
		for _, b := range bad {
			if slices.Contains(k, b) {
				t.Errorf("keep has %s: %v", b, k)
			}
		}
	}

	// Cargo outside the home (custom CARGO_HOME / --root outside $HOME):
	// only its needed subpaths, never cargoHome whole or its credentials.
	other := filepath.Join(base, "cargo-homes", "r1")
	mk(filepath.Join(other, "bin"), filepath.Join(other, "registry"), filepath.Join(other, "git"))
	if err := os.WriteFile(filepath.Join(other, "config.toml"), []byte("[net]\noffline = true\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"credentials", "credentials.toml"} {
		if err := os.WriteFile(filepath.Join(other, name), []byte("token = \"canary\"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	k := gateKeep(plan, home, "", other, "", "", "", roots)
	has(k, filepath.Join(other, "bin"), filepath.Join(other, "registry"), filepath.Join(other, "git"), filepath.Join(other, "config.toml"))
	lacks(k, other, filepath.Join(other, "credentials"), filepath.Join(other, "credentials.toml"))
	// In the home: bin, registry, git, never ~/.cargo.
	k = gateKeep(plan, home, "", cargo, "", "", "", roots)
	has(k, filepath.Join(cargo, "bin"), filepath.Join(cargo, "registry"), filepath.Join(cargo, "git"))
	lacks(k, cargo, home)
	// A subdirectory aliased to ~/.cargo, the home or above: not kept.
	os.RemoveAll(filepath.Join(cargo, "registry"))
	os.RemoveAll(filepath.Join(cargo, "git"))
	link(cargo, filepath.Join(cargo, "registry"))
	link(home, filepath.Join(cargo, "git"))
	k = gateKeep(plan, home, "", cargo, "", "", "", roots)
	has(k, filepath.Join(cargo, "bin"))
	lacks(k, filepath.Join(cargo, "registry"), filepath.Join(cargo, "git"), cargo, home)
	// Missing: not kept.
	os.RemoveAll(filepath.Join(cargo, "bin"))
	lacks(gateKeep(plan, home, "", cargo, "", "", "", roots), filepath.Join(cargo, "bin"))

	// A prefix that is no root and holds none: whole.
	pg := filepath.Join(base, "pg16")
	mk(filepath.Join(pg, "bin"))
	has(gateKeep(plan, home, "", "", filepath.Join(pg, "bin"), "", "", roots), pg, filepath.Join(pg, "bin"))
	// A prefix in the home (below a root): whole.
	mk(filepath.Join(home, "pg", "bin"))
	has(gateKeep(plan, home, "", "", filepath.Join(home, "pg", "bin"), "", "", roots), filepath.Join(home, "pg"))
	// The prefix is a shield root (SPAWN_GATE_PG_BIN=/tmp/bin): its bin
	// and lib that exist, never the root nor a share resolving to it.
	mk(filepath.Join(fakeTmp, "bin"), filepath.Join(fakeTmp, "lib"))
	link(fakeTmp, filepath.Join(fakeTmp, "share"))
	k = gateKeep(plan, home, "", "", filepath.Join(fakeTmp, "bin"), "", "", roots)
	has(k, filepath.Join(fakeTmp, "bin"), filepath.Join(fakeTmp, "lib"))
	lacks(k, fakeTmp, filepath.Join(fakeTmp, "share"))
	// The prefix holds a shield root, as given or as resolved.
	holder := filepath.Join(base, "holder")
	mk(filepath.Join(holder, "bin"), filepath.Join(holder, "run"))
	k = gateKeep(plan, home, "", "", filepath.Join(holder, "bin"), "", "", append(roots, filepath.Join(holder, "run")))
	has(k, filepath.Join(holder, "bin"))
	lacks(k, holder)
	// A shield root not there (yet): its prefix is still never kept whole.
	gone := filepath.Join(base, "gone")
	k = gateKeep(plan, home, "", "", filepath.Join(gone, "bin"), "", "", append(roots, gone))
	lacks(k, gone)
	alias := filepath.Join(base, "alias")
	link(base, alias)
	k = gateKeep(plan, home, "", "", filepath.Join(alias, "bin"), "", "", roots)
	lacks(k, alias, base)
	// System roots and the home's parents: never whole.
	for _, pg := range []string{"/home/bin", "/bin", "/usr/bin", "/var/bin", "/opt/bin", filepath.Join(home, "bin")} {
		lacks(gateKeep(plan, home, "", "", pg, "", "", roots), "/home", "/", "/usr", "/var", "/opt", home)
	}
	if !systemRoot("/private/var") || !systemRoot("/usr") || systemRoot("/usr/local") || systemRoot("/opt/pg16") {
		t.Error("systemRoot")
	}

	// Review round 16 (P1-1): SPAWN_GATE_PG_BIN itself aliased to a shield
	// root is not kept, in either form.
	pgx := filepath.Join(base, "pgx")
	mk(pgx)
	link(fakeTmp, filepath.Join(pgx, "bin"))
	k = gateKeep(plan, home, "", "", filepath.Join(pgx, "bin"), "", "", roots)
	lacks(k, filepath.Join(pgx, "bin"), fakeTmp)
	// A shield root not made yet under an aliased parent (/var/run ->
	// /run, /var/run/user/<uid> absent): a prefix holding where it would
	// be is not kept whole.
	realRun := filepath.Join(base, "realvar", "run")
	mk(filepath.Join(realRun, "bin"), filepath.Join(base, "var"))
	link(realRun, filepath.Join(base, "var", "run"))
	absent := filepath.Join(base, "var", "run", "user", "1000")
	k = gateKeep(plan, home, "", "", filepath.Join(realRun, "bin"), "", "", append(roots, absent))
	has(k, filepath.Join(realRun, "bin"))
	lacks(k, realRun)
	// Review round 16 (P1-2): PATH cannot undo the cargo restriction: a
	// PATH entry ~/.cargo/bin aliased to the home, or naming ~/.cargo, is
	// not kept.
	os.RemoveAll(filepath.Join(cargo, "bin"))
	link(home, filepath.Join(cargo, "bin"))
	k = gateKeep(plan, home, "", cargo, "", filepath.Join(cargo, "bin")+string(os.PathListSeparator)+cargo+string(os.PathListSeparator)+pg, "", roots)
	has(k, pg)
	lacks(k, filepath.Join(cargo, "bin"), cargo, home)
	// Review round 16 (P2-3): a cache on another volume (~/.cargo/registry
	// -> elsewhere) holds neither ~/.cargo nor the home: kept.
	cache := filepath.Join(base, "data01", "cargo-cache")
	mk(cache)
	os.Remove(filepath.Join(cargo, "registry"))
	link(cache, filepath.Join(cargo, "registry"))
	k = gateKeep(plan, home, "", cargo, "", "", "", roots)
	has(k, filepath.Join(cargo, "registry"), cache)
	lacks(k, cargo, home)
	if r := resolvedOrDeepest(absent); r != filepath.Join(realRun, "user", "1000") {
		t.Errorf("resolvedOrDeepest %s", r)
	}

	// Review round 17 (P1-1): no kept path is over or under a mandatory or
	// sensitive mask, in any form: ~/.cargo/registry aliased to an engine
	// home or below one, PATH inside a credential directory, RUSTUP_HOME
	// holding an engine home, git inside a forbidden path.
	engine := filepath.Join(base, "engines", "claude")
	forbid := filepath.Join(base, "forbid")
	mk(filepath.Join(engine, "sub"), filepath.Join(home, ".ssh", "bin"), forbid)
	mplan := &sandbox.Plan{Mask: []string{forbid}, SensitiveMasks: gateSensitiveMasks(home, nil, "", []string{engine})}
	for _, to := range []string{engine, filepath.Join(engine, "sub")} {
		os.Remove(filepath.Join(cargo, "registry"))
		link(to, filepath.Join(cargo, "registry"))
		k = gateKeep(mplan, home, "", cargo, "", "", "", roots)
		lacks(k, filepath.Join(cargo, "registry"), to)
	}
	k = gateKeep(mplan, home, filepath.Join(base, "engines"), "", "", filepath.Join(home, ".ssh", "bin")+":"+pg, filepath.Join(forbid, "git"), roots)
	has(k, pg)
	lacks(k, filepath.Join(home, ".ssh", "bin"), filepath.Join(base, "engines"), filepath.Join(forbid, "git"))
}

func TestAutoGateCapMB(t *testing.T) {
	for _, tc := range []struct{ budget, want int64 }{
		{983040, 978944},
		{131072, 126976},
		{65536, 61440},
		{12288, 8192},
		{12287, DefaultGateCapMB},
		{4096, DefaultGateCapMB},
		{0, DefaultGateCapMB},
		{-1, DefaultGateCapMB},
	} {
		if got := AutoGateCapMB(tc.budget); got != tc.want {
			t.Errorf("AutoGateCapMB(%d) = %d, want %d", tc.budget, got, tc.want)
		}
	}
}

func TestCairnL0BudgetCrossRepoInvariants(t *testing.T) {
	for _, grant := range []int32{4096, 8192, 12288, 16384, 20480, 40960, 81920} {
		usable := SpawnL0BudgetUsableTmpfsMb(grant, HeadroomMB)
		floor := SpawnL0BudgetFittedMinFreeGb(grant, HeadroomMB, DefaultMinFreeGB)
		if FloorOverCap(int64(floor), int64(usable)) {
			t.Fatalf("grant=%d floor=%d exceeds usable=%d", grant, floor, usable)
		}
		if rt := SpawnL0BudgetUsableTmpfsMb(SpawnL0BudgetGrantForUsableMb(usable, HeadroomMB), HeadroomMB); rt != usable {
			t.Fatalf("round-trip usable mismatch for grant=%d: got %d want %d", grant, rt, usable)
		}
	}
	if got := SpawnL0BudgetAdaptiveGateGrantMb(0, 4096, HeadroomMB); got != 12288 {
		t.Fatalf("4 GiB overflow escalation = %d, want 12288", got)
	}
	if got := SpawnL0BudgetAdaptiveGateGrantMb(0, 8192, HeadroomMB); got != 12288 {
		t.Fatalf("8 GiB dead-zone overflow escalation = %d, want 12288", got)
	}
}

func TestDynamicGrantMountSizingAndAutoCap(t *testing.T) {
	h := newHarness(t)
	if err := h.exec.cfg.Budget.SetTotal(983040); err != nil {
		t.Fatal(err)
	}
	h.exec.SetTmpfsBudget(983040)
	h.exec.SetLimits(0, 0)
	if capMB, _ := h.exec.Limits(); capMB != 978944 {
		t.Fatalf("960 GiB auto cap = %d, want 978944", capMB)
	}
	ctl := h.controller(fakeGate{SleepS: 30}, nil)
	for _, tc := range []struct {
		name             string
		explicitCap      int64
		costMB, wantSize int64
	}{
		{"small 24G on 960G auto", 0, 24576, 20480},
		{"large 128G on 960G auto", 0, 131072, 126976},
		{"explicit cap clamps mount", 32768, 131072, 32768},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h.exec.SetLimits(tc.explicitCap, 0)
			g := h.grant(1, ctl, 60, func(g *proto.Grant) { g.Cost["tmpfs_mb"] = tc.costMB })
			started, err := h.exec.Start(g, h.dir(g))
			if err != nil {
				t.Fatalf("Start: %v", err)
			}
			j := started.(*Job)
			if b, ok := j.backing.(Tmpfs); !ok || b.SizeMB != tc.wantSize || j.gateCapMB != tc.wantSize {
				t.Errorf("backing=%#v gateCap=%d, want %d", j.backing, j.gateCapMB, tc.wantSize)
			}
			j.Cancel("fenced")
			h.wait(j)
		})
	}
	h.exec.SetLimits(0, 0)
	under := h.grant(2, ctl, 60, func(g *proto.Grant) { g.Cost["tmpfs_mb"] = 6144 })
	if _, err := h.exec.Start(under, h.dir(under)); !errors.Is(err, heartbeat.ErrRefused) {
		t.Fatalf("6 GiB grant below 8 GiB floor = %v, want ErrRefused", err)
	}
	h128 := newHarness(t)
	b128 := watchdog.NewBudget(131072)
	h128.exec.cfg.Budget = b128
	h128.exec.cfg.Tiers = tiers.New(tiers.Config{L0: b128, NoRAMBound: true})
	h128.exec.SetTmpfsBudget(131072)
	h128.exec.SetLimits(0, 0)
	over := h128.grant(3, h128.controller(fakeGate{}, nil), 60, func(g *proto.Grant) { g.Cost["tmpfs_mb"] = 163840 })
	if _, err := h128.exec.Start(over, h128.dir(over)); !errors.Is(err, heartbeat.ErrRefused) || !errors.Is(err, tiers.ErrNoRoom) {
		t.Fatalf("160 GiB grant on 128 GiB node = %v, want ErrRefused + ErrNoRoom", err)
	}
}

func TestJobReportsTmpfsPeakMB(t *testing.T) {
	h := newHarness(t)
	release := filepath.Join(t.TempDir(), "release")
	ctl := h.controller(fakeGate{}, map[string]testrepo.File{
		"scripts/rsi/gate.sh": {Body: "#!/bin/sh\nwhile [ ! -f '" + release + "' ]; do sleep 0.02; done\nexit 0\n", Exec: true},
	})
	h.probe.setSlot(512<<20+1, 16<<30)
	g := h.grant(1, ctl, 60, nil)
	started, err := h.exec.Start(g, h.dir(g))
	if err != nil {
		t.Fatal(err)
	}
	j := started.(*Job)
	deadline := time.Now().Add(10 * time.Second)
	for h.wd.PeakUsedMB(j.id) != 513 {
		if time.Now().After(deadline) {
			j.Cancel("fenced")
			h.wait(j)
			t.Fatalf("PeakUsedMB never reached 513 (pgid=%d)", j.Pgid())
		}
		h.wd.Tick()
		time.Sleep(10 * time.Millisecond)
	}
	h.probe.setSlot(128<<20, 16<<30)
	h.wd.Tick()
	if got := h.wd.PeakUsedMB(j.id); got != 513 {
		t.Fatalf("PeakUsedMB dropped to %d", got)
	}
	if err := os.WriteFile(release, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	h.wait(j)
	raw, _ := h.read(g)
	var m result.Meta
	if err := json.Unmarshal([]byte(raw), &m); err != nil {
		t.Fatalf("unmarshal meta: %v\n%s", err, raw)
	}
	if m.TmpfsPeakMB != 513 || m.Validate() != nil {
		t.Fatalf("meta.TmpfsPeakMB = %d, validate = %v\n%s", m.TmpfsPeakMB, m.Validate(), raw)
	}
}

func TestL1JobReportsDirPeakMB(t *testing.T) {
	h := newHarness(t)
	l1Root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	statfs := func(string) (hostdisk.Usage, error) {
		return hostdisk.Usage{TotalBytes: 1 << 40, FreeBytes: 1 << 40, AvailBytes: 1 << 40}, nil
	}
	h.exec.cfg.Tiers = tiers.New(tiers.Config{
		L0:         h.exec.cfg.Budget,
		NoRAMBound: true,
		L1CapMB:    1024,
		L1Roots:    []string{l1Root},
		Statfs:     statfs,
	})
	// Write a 3 MiB artifact inside the L1 slot directory so dirUsedMB reports >= 3 MiB.
	ctl := h.controller(fakeGate{}, map[string]testrepo.File{
		"scripts/rsi/gate.sh": {Body: "#!/bin/sh\ndd if=/dev/zero of=\"$HOME/blob.bin\" bs=1048576 count=3 2>/dev/null\nexit 0\n", Exec: true},
	})
	g := h.grant(1, ctl, 60, nil)
	g.Cost = map[string]int64{"gate_sandbox": 1, tiers.KeyL1: 256}
	started, err := h.exec.Start(g, h.dir(g))
	if err != nil {
		t.Fatal(err)
	}
	j := started.(*Job)
	h.wait(j)
	raw, _ := h.read(g)
	var m result.Meta
	if err := json.Unmarshal([]byte(raw), &m); err != nil {
		t.Fatalf("unmarshal meta: %v\n%s", err, raw)
	}
	if m.TmpfsPeakMB < 3 || m.Validate() != nil {
		t.Fatalf("L1 meta.TmpfsPeakMB = %d (want >= 3), validate = %v\n%s", m.TmpfsPeakMB, m.Validate(), raw)
	}
}
