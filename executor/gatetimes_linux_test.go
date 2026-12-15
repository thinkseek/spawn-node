//go:build linux

package executor

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/thinkseek/spawn-node/internal/testrepo"
	"github.com/thinkseek/spawn-node/proto"
	"github.com/thinkseek/spawn-node/sandbox"
)

// In the real sandbox the gate reads GateTimesDir, never writes it; a
// GateTimesDir the gate masks (below the node's home) is left out of the plan
// instead of failing the gate.
func TestGateTimesReadOnlyInSandbox(t *testing.T) {
	bwrapPath := requireNamespaceAndBwrap(t)
	gatePath := filepath.Dir(bwrapPath) + ":/data00/spawn-toolchain/bin:/usr/bin:/bin"
	const gate = `#!/bin/sh
if [ -z "$SPAWN_GATE_TIMES_READ_DIR" ]; then echo unset
else
	if echo x >"$SPAWN_GATE_TIMES_READ_DIR/probe" 2>/dev/null; then echo writable; else echo read-only; fi
	ls -R "$SPAWN_GATE_TIMES_READ_DIR"
fi
printf '{"v":1,"verdict":"accepted"}\n' >"$SPAWN_GATE_VERDICT"
`
	for _, tc := range []struct {
		rel   string
		bound bool
	}{{"gate-times", true}, {".spawn-node/gate-times", false}} {
		h := newNamespaceExecutorHarness(t, gatePath, "/data00/spawn-toolchain/bin", nil)
		h.exec.cfg.GateTimesDir = filepath.Join(h.exec.cfg.Home, filepath.FromSlash(tc.rel))
		writeFile(t, filepath.Join(h.exec.cfg.GateTimesDir, gateTimesRoot, "candidate.012.sh"), "1234")
		ctl := h.controller(fakeGate{}, map[string]testrepo.File{"scripts/rsi/gate.sh": {Body: gate, Exec: true}})
		g := h.grant(1, ctl, 60, func(g *proto.Grant) {
			g.Cost["tmpfs_mb"], g.Env["SPAWN_GATE_MIN_FREE_GB"] = 512, "0"
			delete(g.Env, "SPAWN_GATE_JOBS")
		})
		j, err := h.exec.Start(g, h.dir(g))
		must(t, err)
		h.wait(j.(*Job))
		meta, log := h.read(g)
		var m struct {
			VerdictRaw   *string `json:"verdict_raw"`
			WrapperError string  `json:"wrapper_error"`
		}
		must(t, json.Unmarshal([]byte(meta), &m))
		if m.VerdictRaw == nil || !strings.HasPrefix(*m.VerdictRaw, `{"v":1,"verdict":"accepted"}`) || m.WrapperError != "" {
			t.Fatalf("%s: the gate was not accepted: %s\n%s", tc.rel, meta, log)
		}
		want := "unset\n"
		if tc.bound {
			want = "read-only\n"
		}
		if !strings.HasPrefix(log, want) {
			t.Errorf("%s: gate saw %q, want it to start with %q", tc.rel, log, want)
		}
		if tc.bound && !strings.Contains(log, "candidate.012.sh") {
			t.Errorf("%s: the gate does not see the kept times: %q", tc.rel, log)
		}
		if b, err := os.ReadFile(filepath.Join(h.exec.cfg.GateTimesDir, gateTimesRoot, "candidate.012.sh")); err != nil || string(b) != "1234" {
			t.Errorf("%s: the kept times changed: %q, %v", tc.rel, b, err)
		}
	}
}

// An L0 slot is a tmpfs in the gate's own mount namespace: what the gate
// writes under it is gone on the host when the gate ends. The sandbox reads
// the plan's HarvestDir before that and reports it with the verdict; the
// next gate then reads it back through the read-only bind. An L1 slot (the
// job's own directory) reports the same way.
func TestGateTimesHarvestFromTmpfsSlot(t *testing.T) {
	requireNamespaceAndBwrap(t)
	for _, tc := range []struct {
		name       string
		tmpfsMB    int64
		keptOnHost bool // the slot's directory outlives the gate
	}{{"L0 tmpfs", 16, false}, {"L1 directory", 0, true}} {
		t.Run(tc.name, func(t *testing.T) { gateTimesHarvest(t, tc.tmpfsMB, tc.keptOnHost) })
	}
}

func gateTimesHarvest(t *testing.T, tmpfsMB int64, keptOnHost bool) {
	t.Helper()
	exe, err := os.Executable()
	must(t, err)
	slot := filepath.Join(t.TempDir(), "w", "g00")
	must(t, os.MkdirAll(slot, 0o700))
	dst := filepath.Join(t.TempDir(), "gate-times")
	const times = `g="$XDG_CACHE_HOME/spawn/gate-times/` + gateTimesRoot + `"
mkdir -p "$g"
echo 4200 >"$g/candidate.check-web.sh"
printf 'spawn-core\tlib\tspawn_core\t1234\n' >"$g/check-tests-weights.tsv"
mkfifo "$g/candidate.fifo.sh" 2>/dev/null
ln -s "$g/candidate.check-web.sh" "$g/candidate.link.sh"
mkdir -p "$g/nested"
`
	const accepted = `printf '{"v":1,"verdict":"accepted"}\n' >"$SPAWN_GATE_VERDICT"
`
	run := func(gate string, bind bool) (o sandbox.Outcome, out string) {
		t.Helper()
		plan := &sandbox.Plan{
			Slot: slot, TmpfsMB: tmpfsMB, Mkdirs: []string{"h", "o"}, Argv: []string{"/bin/sh", "-c", gate},
			Env:     []string{"PATH=/usr/bin:/bin", "HOME=" + slot + "/h", "XDG_CACHE_HOME=" + slot + "/h/.cache", "SPAWN_GATE_VERDICT=" + slot + "/o/verdict"},
			Verdict: "o/verdict", HarvestDir: gateTimesSlotDir,
		}
		if bind {
			plan.Binds = []sandbox.Bind{{Src: dst, Dst: "gate-times-ro"}}
			plan.Env = append(plan.Env, "SPAWN_GATE_TIMES_READ_DIR="+slot+"/gate-times-ro")
		}
		var log bytes.Buffer
		p, err := sandbox.Namespace{Exe: exe}.Start(context.Background(), plan, &log, &log)
		must(t, err)
		<-p.Done()
		return p.Outcome(), log.String()
	}
	acceptedGate := func(o *sandbox.Outcome) {
		t.Helper()
		if o.Signal != nil || o.ExitCode == nil || *o.ExitCode != 0 || !o.HasVerdict || !gateAccepted(o) {
			t.Fatalf("the gate was not accepted: %+v", *o)
		}
	}

	o, _ := run(times+accepted, false)
	acceptedGate(&o)
	want := map[string]string{
		gateTimesRoot + "/candidate.check-web.sh":  "4200\n",
		gateTimesRoot + "/check-tests-weights.tsv": "spawn-core\tlib\tspawn_core\t1234\n",
	}
	if len(o.Harvest) != len(want) {
		t.Fatalf("harvested %q, want exactly %q", slices.Sorted(maps.Keys(o.Harvest)), slices.Sorted(maps.Keys(want)))
	}
	for k, v := range want {
		if string(o.Harvest[k]) != v {
			t.Errorf("%s = %q, want %q", k, o.Harvest[k], v)
		}
	}
	// For a tmpfs slot that was the only way out: the host's slot never
	// held them.
	if _, err := os.Lstat(filepath.Join(slot, gateTimesSlotDir)); keptOnHost != (err == nil) {
		t.Fatalf("the slot's %s on the host: %v (kept there: %v)", gateTimesSlotDir, err, keptOnHost)
	}
	must(t, harvestGateTimesMap(o.Harvest, dst))
	if got := readFile(t, filepath.Join(dst, gateTimesRoot, "candidate.check-web.sh")); got != "4200" {
		t.Errorf("kept time %q", got)
	}
	if got := readFile(t, filepath.Join(dst, gateTimesRoot, "check-tests-weights.tsv")); got != "spawn-core\tlib\tspawn_core\t1234\n" {
		t.Errorf("kept weights %q", got)
	}

	// The next L0 gate reads them back (the bind is read-only:
	// TestGateTimesReadOnlyInSandbox).
	o, out := run(`cat "$SPAWN_GATE_TIMES_READ_DIR/`+gateTimesRoot+`/candidate.check-web.sh"
`+accepted, true)
	acceptedGate(&o)
	if out != "4200" {
		t.Errorf("the next gate saw %q", out)
	}

	// A gate that did not run to exit 0 reports nothing, and changes nothing.
	o, _ = run(`echo 9999 >"$g/candidate.check-web.sh"
`+times+`exit 3
`, false)
	if o.Signal != nil || o.ExitCode == nil || *o.ExitCode != 3 || len(o.Harvest) != 0 || gateAccepted(&o) {
		t.Errorf("a failed gate: %+v", o)
	}
	must(t, harvestGateTimesMap(o.Harvest, dst))
	if got := readFile(t, filepath.Join(dst, gateTimesRoot, "candidate.check-web.sh")); got != "4200" {
		t.Errorf("a failed gate changed the kept time to %q", got)
	}
}

// tmpfsSpy is the real launcher, remembering whether the last gate's slot
// was a tmpfs.
type tmpfsSpy struct {
	sandbox.Namespace
	mu      sync.Mutex
	tmpfsMB int64
}

func (s *tmpfsSpy) Start(ctx context.Context, p *sandbox.Plan, stdout, stderr io.Writer) (*sandbox.Process, error) {
	s.mu.Lock()
	s.tmpfsMB = p.TmpfsMB
	s.mu.Unlock()
	return s.Namespace.Start(ctx, p, stdout, stderr)
}

const tmpfsGateTimesGate = `#!/bin/sh
g="$XDG_CACHE_HOME/spawn/gate-times/` + gateTimesRoot + `"
[ ! -d c/fake/times ] || { mkdir -p "$g" && cp -R c/fake/times/. "$g/"; }
echo "seen:$(cat "$SPAWN_GATE_TIMES_READ_DIR/` + gateTimesRoot + `/candidate.check-web.sh" 2>&1)"
[ ! -f c/fake/verdict ] || cp c/fake/verdict "$SPAWN_GATE_VERDICT"
exit "$(cat c/fake/exit)"
`

// Through the executor: what an accepted L0 gate (a tmpfs slot) writes under
// its home reaches the node's GateTimesDir, the next L0 gate reads it there,
// and a gate that was not accepted leaves none.
func TestGateTimesPersistFromTmpfsGate(t *testing.T) {
	bwrapPath := requireNamespaceAndBwrap(t)
	h := newNamespaceExecutorHarness(t, filepath.Dir(bwrapPath)+":/data00/spawn-toolchain/bin:/usr/bin:/bin", "/data00/spawn-toolchain/bin", nil)
	spy := &tmpfsSpy{Namespace: sandbox.Namespace{}}
	spy.Namespace = h.exec.cfg.Launcher.(sandbox.Namespace)
	h.exec.cfg.Launcher = spy
	h.exec.cfg.GateTimesDir = filepath.Join(h.exec.cfg.Home, "gate-times")
	times := map[string]testrepo.File{
		"fake/times/candidate.check-web.sh":  {Body: "4200"},
		"fake/times/check-tests-weights.tsv": {Body: "spawn-core\tlib\tspawn_core\t1234"},
	}
	accepted, rejected := `{"v":1,"verdict":"accepted"}`, `{"v":1,"verdict":"rejected","reason":"012.sh: unsolved on the candidate"}`
	for _, tc := range []struct {
		name    string
		gate    fakeGate
		times   bool
		wantLog string
	}{
		{"the first gate has nothing to read yet", fakeGate{Verdict: &accepted}, true, "seen:cat: "},
		{"the next gate reads what it kept", fakeGate{Verdict: &accepted}, false, "seen:4200\n"},
		{"a rejected gate leaves them", fakeGate{Verdict: &rejected}, true, ""},
		{"a gate that exits 1 leaves them", fakeGate{Exit: 1, Verdict: &accepted}, true, ""},
	} {
		files := map[string]testrepo.File{"scripts/rsi/gate.sh": {Body: tmpfsGateTimesGate, Exec: true}}
		if tc.times {
			files["fake/times/candidate.check-web.sh"] = testrepo.File{Body: "9999"}
			for k, v := range times {
				files[k] = v
			}
		}
		ctl := h.controller(tc.gate, files)
		g := h.grant(1, ctl, 60, func(g *proto.Grant) {
			g.Cost["tmpfs_mb"], g.Env["SPAWN_GATE_MIN_FREE_GB"] = 512, "0"
			delete(g.Env, "SPAWN_GATE_JOBS")
		})
		j, err := h.exec.Start(g, h.dir(g))
		must(t, err)
		h.wait(j.(*Job))
		meta, log := h.read(g)
		spy.mu.Lock()
		tmpfsMB := spy.tmpfsMB
		spy.mu.Unlock()
		if tmpfsMB <= 0 {
			t.Fatalf("%s: the gate ran on a directory slot (tmpfs_mb %d), not on tmpfs", tc.name, tmpfsMB)
		}
		if !strings.HasPrefix(log, tc.wantLog) {
			t.Errorf("%s: the gate logged %q, want it to start with %q", tc.name, log, tc.wantLog)
		}
		var m struct {
			ExitCode     int     `json:"exit_code"`
			VerdictRaw   *string `json:"verdict_raw"`
			WrapperError string  `json:"wrapper_error"`
		}
		must(t, json.Unmarshal([]byte(meta), &m))
		if m.WrapperError != "" || m.VerdictRaw == nil || m.ExitCode != tc.gate.Exit {
			t.Fatalf("%s: the gate did not run as meant: %s\n%s", tc.name, meta, log)
		}
	}
	dst := filepath.Join(h.exec.cfg.GateTimesDir, gateTimesRoot)
	if got := readFile(t, filepath.Join(dst, "candidate.check-web.sh")); got != "4200" {
		t.Errorf("kept time %q", got)
	}
	if got := readFile(t, filepath.Join(dst, "check-tests-weights.tsv")); got != "spawn-core\tlib\tspawn_core\t1234\n" {
		t.Errorf("kept weights %q", got)
	}
	if ents, _ := os.ReadDir(filepath.Join(h.exec.cfg.GateTimesDir)); len(ents) != 1 || ents[0].Name() != gateTimesRoot {
		t.Errorf("%s holds %v", h.exec.cfg.GateTimesDir, ents)
	}
}
