package executor

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"

	"github.com/thinkseek/spawn-node/internal/testrepo"
	"github.com/thinkseek/spawn-node/proto"
	"github.com/thinkseek/spawn-node/sandbox"
)

const (
	gateTimesRoot = "1111111111111111111111111111111111111111"
	gateTimesSrc  = "h/.cache/spawn/gate-times"
)

func writeFile(t *testing.T, path, body string) {
	t.Helper()
	must(t, os.MkdirAll(filepath.Dir(path), 0o755))
	must(t, os.WriteFile(path, []byte(body), 0o644))
}

func readFile(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	must(t, err)
	return string(b)
}

// harvestSlot harvests a slot's gate-times directory as the executor does
// for a launcher that reports no harvest of its own.
func harvestSlot(src, dst string) error {
	return harvestGateTimesMap(sandbox.ReadHarvestDir(src), dst)
}

func weightLines(keys ...string) string {
	var b strings.Builder
	for _, k := range keys {
		fmt.Fprintf(&b, "%s\t3\n", k)
	}
	return b.String()
}

func TestHarvestGateTimes(t *testing.T) {
	type step struct {
		name string
		// Files under <src>/gate-times (and dst): a value starting with
		// "link:" makes the path a symlink to the rest.
		files map[string]string
		want  map[string]string // files under dst afterwards ("" is absent)
	}
	runs := []step{
		{name: "times, weights and junk", files: map[string]string{
			gateTimesRoot + "/candidate.012.sh":               " 1234\n",
			gateTimesRoot + "/base.check-tests.sh":            "5678",
			gateTimesRoot + "/check-tests-weights.tsv":        weightLines("a\tlib\tsession", "b\ttest\tunit_test") + "\n",
			gateTimesRoot + "/other.012.sh":                   "9",
			gateTimesRoot + "/candidate.012.sh.bak":           "9",
			gateTimesRoot + "/candidate.x.txt":                "9",
			gateTimesRoot + "/zero.sh":                        "0",
			gateTimesRoot + "/candidate.zero.sh":              "0",
			gateTimesRoot + "/candidate.neg.sh":               "-5",
			gateTimesRoot + "/candidate.plus.sh":              "+5",
			gateTimesRoot + "/candidate.float.sh":             "1.5",
			gateTimesRoot + "/candidate.words.sh":             "12 34",
			gateTimesRoot + "/candidate.empty.sh":             "",
			gateTimesRoot + "/candidate.day.sh":               "86400000",
			gateTimesRoot + "/candidate.over.sh":              "86400001",
			gateTimesRoot + "/candidate.huge.sh":              "99999999",
			gateTimesRoot + "/candidate.overflow.sh":          "99999999999999999999999",
			gateTimesRoot + "/candidate.long.sh":              "123456789012345678901234567890123",
			gateTimesRoot + "/weights\tlib\tx\t3":             "",
			"not-a-root/candidate.012.sh":                     "9",
			"111111111111111111111111111111111111111A/x.sh":   "9",
			"222222222222222222222222222222222222222/c/x.sh":  "9",
			"3333333333333333333333333333333333333333/c/x.sh": "9",
		}, want: map[string]string{
			gateTimesRoot + "/candidate.012.sh":         "1234",
			gateTimesRoot + "/base.check-tests.sh":      "5678",
			gateTimesRoot + "/candidate.day.sh":         "86400000",
			gateTimesRoot + "/candidate.zero.sh":        "",
			gateTimesRoot + "/candidate.over.sh":        "",
			gateTimesRoot + "/candidate.long.sh":        "",
			gateTimesRoot + "/other.012.sh":             "",
			"222222222222222222222222222222222222222/c": "",
			"not-a-root": "",
			gateTimesRoot + "/check-tests-weights.tsv": "a\tlib\tsession\t3\nb\ttest\tunit_test\t3\n",
		}},
		{name: "a scoped run keeps the keys it did not measure", files: map[string]string{
			gateTimesRoot + "/check-tests-weights.tsv": "b\ttest\tunit_test\t9\nc\tdoc\tguide\t1\n",
		}, want: map[string]string{
			gateTimesRoot + "/check-tests-weights.tsv": "a\tlib\tsession\t3\nb\ttest\tunit_test\t9\nc\tdoc\tguide\t1\n",
			gateTimesRoot + "/candidate.012.sh":        "1234",
		}},
		{name: "a malformed weights file replaces nothing", files: map[string]string{
			gateTimesRoot + "/check-tests-weights.tsv": "d\tlib\tnew\t4\ne\tbin\tbad\t0\n",
		}, want: map[string]string{
			gateTimesRoot + "/check-tests-weights.tsv": "a\tlib\tsession\t3\nb\ttest\tunit_test\t9\nc\tdoc\tguide\t1\n",
		}},
		{name: "an oversized weights file replaces nothing", files: map[string]string{
			gateTimesRoot + "/check-tests-weights.tsv": "d\tlib\tnew\t4\n" + strings.Repeat("\n", gateWeightsBytes),
		}, want: map[string]string{
			gateTimesRoot + "/check-tests-weights.tsv": "a\tlib\tsession\t3\nb\ttest\tunit_test\t9\nc\tdoc\tguide\t1\n",
		}},
		{name: "more than 512 lines are too many, repeated keys or not", files: map[string]string{
			gateTimesRoot + "/check-tests-weights.tsv": strings.Repeat(weightLines("a\tlib\tsession"), gateWeightsKeys+1),
		}, want: map[string]string{
			gateTimesRoot + "/check-tests-weights.tsv": "a\tlib\tsession\t3\nb\ttest\tunit_test\t9\nc\tdoc\tguide\t1\n",
		}},
		{name: "exactly 512 lines are kept", files: map[string]string{
			gateTimesRoot + "/check-tests-weights.tsv": strings.Repeat(weightLines("a\tlib\tsession"), gateWeightsKeys),
		}, want: map[string]string{
			gateTimesRoot + "/check-tests-weights.tsv": "a\tlib\tsession\t3\nb\ttest\tunit_test\t9\nc\tdoc\tguide\t1\n",
		}},
		{name: "an oversized time and symlinks are skipped", files: map[string]string{
			gateTimesRoot + "/candidate.big.sh":      "123456789012345678901234567890123",
			gateTimesRoot + "/candidate.link.sh":     "link:" + gateTimesRoot + "/candidate.012.sh",
			gateTimesRoot + "/link-to-kept.tsv":      "link:check-tests-weights.tsv",
			gateTimesRoot + "/candidate.nested/x.sh": "",
		}, want: map[string]string{
			gateTimesRoot + "/candidate.big.sh":  "",
			gateTimesRoot + "/candidate.link.sh": "",
			gateTimesRoot + "/candidate.dir.sh":  "",
		}},
		{name: "a symlinked repository root is skipped", files: map[string]string{
			"4444444444444444444444444444444444444444": "link:" + gateTimesRoot,
		}},
	}
	src, dst := filepath.Join(t.TempDir(), "slot", gateTimesSrc), t.TempDir()
	for _, run := range runs {
		for p, body := range run.files {
			if target, ok := strings.CutPrefix(body, "link:"); ok {
				must(t, os.Symlink(target, filepath.Join(src, p)))
				continue
			}
			writeFile(t, filepath.Join(src, p), body)
		}
		must(t, harvestSlot(src, dst))
		for p, want := range run.want {
			got, err := os.ReadFile(filepath.Join(dst, p))
			switch {
			case want == "" && os.IsNotExist(err):
			case err != nil:
				t.Errorf("%s: %s: %v", run.name, p, err)
			case string(got) != want:
				t.Errorf("%s: %s = %q, want %q", run.name, p, got, want)
			}
		}
		if ents, _ := os.ReadDir(dst); len(ents) != 1 || ents[0].Name() != gateTimesRoot {
			t.Errorf("%s: %s holds %v", run.name, dst, ents)
		}
	}

	t.Run("the cache path is never followed", func(t *testing.T) {
		real := t.TempDir()
		writeFile(t, filepath.Join(real, gateTimesRoot, "candidate.012.sh"), "1234")
		// Each of the gate's cache directories, in turn, is a symlink elsewhere.
		for _, rel := range []string{"h", "h/.cache", "h/.cache/spawn", gateTimesSrc} {
			slot := filepath.Join(t.TempDir(), "slot")
			writeFile(t, filepath.Join(slot, gateTimesSrc, ".keep"), "")
			must(t, os.RemoveAll(filepath.Join(slot, rel)))
			must(t, os.Symlink(real, filepath.Join(slot, rel)))
			dst := t.TempDir()
			if err := harvestSlot(filepath.Join(slot, gateTimesSrc), dst); err != nil {
				t.Fatal(err)
			}
			if ents, _ := os.ReadDir(dst); len(ents) != 0 {
				t.Errorf("%s is a symlink: harvested %v", rel, ents)
			}
		}
	})

	t.Run("no more than 16 repository roots", func(t *testing.T) {
		src, dst := filepath.Join(t.TempDir(), gateTimesSrc), t.TempDir()
		for i := range gateTimeMaxRoots + 1 {
			root := fmt.Sprintf("%040x", i)
			writeFile(t, filepath.Join(src, root, "candidate.012.sh"), "100")
			if _, err := os.Lstat(filepath.Join(dst, root, "candidate.012.sh")); err == nil {
				t.Errorf("root %d harvested", i)
			}
		}
		must(t, harvestSlot(src, dst))
		ents, _ := os.ReadDir(dst)
		if len(ents) != gateTimeMaxRoots {
			t.Fatalf("%d roots harvested, want %d", len(ents), gateTimeMaxRoots)
		}
	})

	t.Run("the weights file is capped at 512 keys, the measured ones first", func(t *testing.T) {
		src, dst := filepath.Join(t.TempDir(), gateTimesSrc), t.TempDir()
		var kept []string
		for i := range gateWeightsKeys {
			kept = append(kept, fmt.Sprintf("p%03d\tlib\told%d", i, i))
		}
		writeFile(t, filepath.Join(dst, gateTimesRoot, gateWeightsName), weightLines(kept...))
		// p000 is measured again, with a new weight.
		writeFile(t, filepath.Join(src, gateTimesRoot, gateWeightsName), "p000\tlib\told0\t7\nzz\tbin\tnew\t2\n")
		must(t, harvestSlot(src, dst))
		lines := strings.Split(strings.TrimSuffix(readFile(t, filepath.Join(dst, gateTimesRoot, gateWeightsName)), "\n"), "\n")
		if len(lines) != gateWeightsKeys {
			t.Fatalf("%d lines, want %d", len(lines), gateWeightsKeys)
		}
		// Sorted by key; the one key dropped is the last one this run did not measure.
		for i, want := range []string{"p000\tlib\told0\t7", "p001\tlib\told1\t3", "p510\tlib\told510\t3", "zz\tbin\tnew\t2"} {
			if got := lines[[...]int{0, 1, 510, 511}[i]]; got != want {
				t.Errorf("line %q, want %q", got, want)
			}
		}
		if slices.Contains(lines, "p511\tlib\told511\t3") {
			t.Error("a key this run did not measure was kept over a measured one")
		}
	})

	t.Run("a missing cache harvests nothing", func(t *testing.T) {
		dst := t.TempDir()
		must(t, harvestSlot(filepath.Join(t.TempDir(), gateTimesSrc), dst))
		if ents, _ := os.ReadDir(dst); len(ents) != 0 {
			t.Errorf("harvested %v", ents)
		}
	})

	t.Run("an unwritable directory is an error", func(t *testing.T) {
		if os.Getuid() == 0 {
			t.Skip("root writes anywhere")
		}
		src, dst := filepath.Join(t.TempDir(), gateTimesSrc), t.TempDir()
		writeFile(t, filepath.Join(src, gateTimesRoot, "candidate.012.sh"), "1234")
		must(t, os.Chmod(dst, 0o500))
		defer os.Chmod(dst, 0o700)
		if err := harvestSlot(src, dst); err == nil {
			t.Error("harvested into a read-only directory")
		}
	})
}

func TestSetCheckTestsShards(t *testing.T) {
	for _, c := range []struct{ jobs, grant, want string }{
		{"192", "", "6"}, {"24", "", "6"}, {"20", "", "5"}, {"16", "", "4"}, {"10", "", "3"}, {"9", "", "2"},
		{"8", "", "2"}, {"1", "", "2"}, {"0", "", "2"}, {"-3", "", "2"}, {"many", "", "2"}, {"24", "3", ""}, // the grant's value is applied after
	} {
		envm := map[string]string{"SPAWN_GATE_JOBS": c.jobs}
		grant := map[string]string{}
		if c.grant != "" {
			grant["SPAWN_CHECK_TESTS_SHARDS"] = c.grant
		}
		setCheckTestsShards(envm, grant)
		if got := envm["SPAWN_CHECK_TESTS_SHARDS"]; got != c.want {
			t.Errorf("jobs %q, grant %q: shards %q, want %q", c.jobs, c.grant, got, c.want)
		}
	}
	// A grant cannot carry it today: it is not in GATE_ENV.
	if err := proto.CheckGrantEnv(map[string]string{"SPAWN_CHECK_TESTS_SHARDS": "3"}); err == nil {
		t.Error("a grant may name SPAWN_CHECK_TESTS_SHARDS")
	}
}

func TestGateAccepted(t *testing.T) {
	exit, bad, signal := 0, 1, 9
	accepted := `{"v":1,"verdict":"accepted","base":"` + h0() + `","candidate":"` + h0() + `"}` + "\n"
	atCap := accepted + strings.Repeat(" ", sandbox.MaxVerdict-len(accepted))
	overCap := atCap + " "
	for _, c := range []struct {
		name string
		o    sandbox.Outcome
		want bool
	}{
		{"accepted", sandbox.Outcome{Started: true, ExitCode: &exit, HasVerdict: true, Verdict: []byte(accepted)}, true},
		{"verdict at cap", sandbox.Outcome{Started: true, ExitCode: &exit, HasVerdict: true, Verdict: []byte(atCap)}, true},
		{"verdict over cap", sandbox.Outcome{Started: true, ExitCode: &exit, HasVerdict: true, Verdict: []byte(overCap)}, false},
		{"has verdict false", sandbox.Outcome{Started: true, ExitCode: &exit, Verdict: []byte(accepted)}, false},
		{"rejected", sandbox.Outcome{Started: true, ExitCode: &exit, HasVerdict: true, Verdict: []byte(`{"v":1,"verdict":"rejected"}`)}, false},
		{"no verdict field", sandbox.Outcome{Started: true, ExitCode: &exit, HasVerdict: true, Verdict: []byte(`{"v":1}`)}, false},
		{"exit 1", sandbox.Outcome{Started: true, ExitCode: &bad, HasVerdict: true, Verdict: []byte(accepted)}, false},
		{"signalled", sandbox.Outcome{Started: true, Signal: &signal, HasVerdict: true, Verdict: []byte(accepted)}, false},
		{"never started", sandbox.Outcome{HasVerdict: true, Verdict: []byte(accepted)}, false},
		{"no verdict", sandbox.Outcome{Started: true, ExitCode: &exit}, false},
		{"not v1", sandbox.Outcome{Started: true, ExitCode: &exit, HasVerdict: true, Verdict: []byte(`{"v":2,"verdict":"accepted"}`)}, false},
		{"malformed", sandbox.Outcome{Started: true, ExitCode: &exit, HasVerdict: true, Verdict: []byte(`{"v":1,"verdict":"accepted"} trailing`)}, false},
		{"another line after the verdict", sandbox.Outcome{Started: true, ExitCode: &exit, HasVerdict: true, Verdict: []byte(accepted + `{"v":1,"verdict":"rejected"}` + "\n")}, false},
		{"a NUL byte", sandbox.Outcome{Started: true, ExitCode: &exit, HasVerdict: true, Verdict: append([]byte(accepted), 0)}, false},
	} {
		o := c.o
		if got := gateAccepted(&o); got != c.want {
			t.Errorf("%s: gateAccepted %v", c.name, got)
		}
	}
}

// gateTimesGate is a gate that writes what c/fake/times holds into its own
// cache, as gate.sh's job_time_note does, then replays fakeGate.
const gateTimesGate = `#!/bin/sh
g="$XDG_CACHE_HOME/spawn/gate-times/` + gateTimesRoot + `"
[ ! -d c/fake/times ] || { mkdir -p "$g" && cp -R c/fake/times/. "$g/"; }
[ ! -f c/fake/verdict ] || cp c/fake/verdict "$SPAWN_GATE_VERDICT"
[ ! -f c/fake/sleep ] || sleep "$(cat c/fake/sleep)"
exit "$(cat c/fake/exit)"
`

func gateTimesHarness(t *testing.T, dir string) *harness {
	t.Helper()
	h := newHarness(t)
	h.exec.cfg.GateTimesDir = dir
	spy := &planSpy{}
	h.exec.cfg.Launcher = spy
	return h
}

func TestGateTimesReadOnlyBindAndShards(t *testing.T) {
	for _, tc := range []struct {
		name, rel string
		wantBind  bool
	}{{"bound", "gate-times", true}, {"under the masked .spawn-node", ".spawn-node/gate-times", false}, {"under the home itself", "", false}} {
		h := newHarness(t)
		dir := h.exec.cfg.Home
		if tc.rel != "" {
			dir = filepath.Join(dir, filepath.FromSlash(tc.rel))
		}
		h.exec.cfg.GateTimesDir = dir
		spy := &planSpy{}
		h.exec.cfg.Launcher = spy
		h.exec.cfg.Cores = 192 // not the host's: 8 slots below give 24 jobs on any machine
		h.exec.SetGateSlots(8)
		writeFile(t, filepath.Join(dir, gateTimesRoot, "candidate.012.sh"), "1234")
		ctl := h.controller(fakeGate{Verdict: ptr(`{"v":1,"verdict":"accepted"}`)}, map[string]testrepo.File{"scripts/rsi/gate.sh": {Body: gateTimesGate, Exec: true}})
		g := h.grant(1, ctl, 60, func(g *proto.Grant) { delete(g.Env, "SPAWN_GATE_JOBS") })
		j, err := h.exec.Start(g, h.dir(g))
		must(t, err)
		h.wait(j.(*Job))
		meta, _ := h.read(g)
		spy.mu.Lock()
		plan := spy.plan
		spy.mu.Unlock()
		bind := slices.Contains(plan.Binds, sandbox.Bind{Src: dir, Dst: "gate-times-ro"})
		readDir := slices.Contains(plan.Env, "SPAWN_GATE_TIMES_READ_DIR="+filepath.Join(plan.Slot, "gate-times-ro"))
		if bind != tc.wantBind || readDir != tc.wantBind {
			t.Errorf("%s: bind %v, env %v, want %v", tc.name, bind, readDir, tc.wantBind)
		}
		if !slices.Contains(plan.Env, "SPAWN_CHECK_TESTS_SHARDS=6") || !slices.Contains(plan.Env, "SPAWN_GATE_JOBS=24") {
			t.Errorf("%s: env %v", tc.name, plan.Env)
		}
		// Never a failed gate over it: the accepted gate was accepted.
		var m struct {
			VerdictRaw   *string `json:"verdict_raw"`
			WrapperError string  `json:"wrapper_error"`
		}
		must(t, json.Unmarshal([]byte(meta), &m))
		if m.VerdictRaw == nil || *m.VerdictRaw != `{"v":1,"verdict":"accepted"}` || m.WrapperError != "" {
			t.Errorf("%s: meta %s", tc.name, meta)
		}
		if tc.wantBind && !slices.Contains(plan.Keep, dir) {
			t.Errorf("%s: Keep lacks %s: %v", tc.name, dir, plan.Keep)
		}
	}
}

func TestGateTimesHarvestedOnlyFromAcceptedGates(t *testing.T) {
	rejected := `{"v":1,"verdict":"rejected","reason":"012.sh: unsolved on the candidate"}`
	for _, tc := range []struct {
		name    string
		gate    fakeGate
		verdict string
		harvest bool
	}{
		{"accepted", fakeGate{}, `{"v":1,"verdict":"accepted"}`, true},
		{"accepted fact", fakeGate{}, "{\"v\":1,\"verdict\":\"accepted\",\"base\":\"" + h0() + "\",\"candidate\":\"" + h0() + "\"}", true},
		{"rejected", fakeGate{Verdict: ptr(rejected)}, rejected, false},
		{"exit 1", fakeGate{Exit: 1, Verdict: ptr(`{"v":1,"verdict":"accepted"}`)}, `{"v":1,"verdict":"accepted"}`, false},
		{"exit 1, no verdict", fakeGate{Exit: 1}, "", false},
		{"no verdict", fakeGate{}, "", false},
		{"timed out", fakeGate{Verdict: ptr(`{"v":1,"verdict":"accepted"}`), SleepS: 5}, `{"v":1,"verdict":"accepted"}`, false},
	} {
		h := gateTimesHarness(t, t.TempDir())
		times := map[string]testrepo.File{
			"scripts/rsi/gate.sh":                   {Body: gateTimesGate, Exec: true},
			"fake/times/candidate.012.sh":           {Body: "1234"},
			"fake/times/check-tests-weights.tsv":    {Body: "spawn-core\tlib\tsession\t3\n"},
			"fake/times/" + gateTimesRoot + "/x.sh": {Body: "9"},
			"fake/verdict":                          {Body: tc.verdict},
			"fake/sleep":                            {Body: fmt.Sprint(tc.gate.SleepS)},
		}
		if tc.gate.Exit != 0 {
			times["fake/exit"] = testrepo.File{Body: fmt.Sprint(tc.gate.Exit)}
		}
		ctl := h.controller(tc.gate, times)
		g := h.grant(1, ctl, 1, nil)
		j, err := h.exec.Start(g, h.dir(g))
		must(t, err)
		h.wait(j.(*Job))
		h.read(g)
		dst := filepath.Join(h.exec.cfg.GateTimesDir, gateTimesRoot)
		time, err := os.ReadFile(filepath.Join(dst, "candidate.012.sh"))
		if got := err == nil && string(time) == "1234"; got != tc.harvest {
			t.Errorf("%s: timing harvested %v (%q, %v), want %v", tc.name, got, time, err, tc.harvest)
		}
		ents, _ := os.ReadDir(h.exec.cfg.GateTimesDir)
		if _, err := os.Stat(filepath.Join(dst, "check-tests-weights.tsv")); (err == nil) != tc.harvest || (len(ents) > 0) != tc.harvest {
			t.Errorf("%s: %s holds %v, harvested %v", tc.name, h.exec.cfg.GateTimesDir, ents, tc.harvest)
		}
	}
}

func ptr(s string) *string { return &s }
func h0() string           { return strings.Repeat("0", 40) }

func TestWebDepsSkippedWhenUnderMaskedRoot(t *testing.T) {
	w := strings.Repeat("b", 64)
	for _, tc := range []struct {
		name     string
		maskRoot bool
		wantBind bool
	}{
		{"outside mask", false, true},
		{"under masked root", true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newHarness(t)
			spy := &planSpy{}
			h.exec.cfg.Launcher = spy
			nm := filepath.Join(h.syncer.WebDir(w), "node_modules")
			must(t, os.MkdirAll(filepath.Join(nm, "left-pad"), 0o755))
			if tc.maskRoot {
				// Mirror N252 production layout where --root sits inside a masked path ($HOME/.spawn-node).
				h.exec.cfg.ForbidReadable = append(h.exec.cfg.ForbidReadable, filepath.Dir(h.syncer.WebDir(w)))
			}
			ctl := h.controller(fakeGate{Verdict: ptr(`{"v":1,"verdict":"accepted"}`)}, nil)
			g := h.grant(1, ctl, 60, func(g *proto.Grant) { g.Requires["web_lock"] = w })
			j, err := h.exec.Start(g, h.dir(g))
			must(t, err)
			h.wait(j.(*Job))
			meta, _ := h.read(g)
			spy.mu.Lock()
			plan := spy.plan
			spy.mu.Unlock()
			gotBind := slices.Contains(plan.Binds, sandbox.Bind{Src: nm, Dst: "c/web/node_modules"})
			if gotBind != tc.wantBind {
				t.Fatalf("web-deps bind=%v, want %v (binds=%v)", gotBind, tc.wantBind, plan.Binds)
			}
			var m struct {
				VerdictRaw   *string `json:"verdict_raw"`
				WrapperError string  `json:"wrapper_error"`
			}
			must(t, json.Unmarshal([]byte(meta), &m))
			if m.VerdictRaw == nil || m.WrapperError != "" {
				t.Fatalf("unexpected wrapper_error or missing verdict: %s", meta)
			}
		})
	}
}

// Audit 188 P2-13: readPlain rejects symlinks, FIFOs and files over the cap,
// checking the opened fd rather than a look-then-open path.
func TestReadPlainRejectsSymlinkFIFOAndOverCap(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "target")
	must(t, os.WriteFile(target, []byte("1234"), 0o600))
	link := filepath.Join(dir, "link")
	must(t, os.Symlink(target, link))
	if b, ok := readPlain(link, 8); ok || b != nil {
		t.Fatalf("symlink read as %q, ok=%v", b, ok)
	}
	fifo := filepath.Join(dir, "fifo")
	must(t, syscall.Mkfifo(fifo, 0o600))
	if b, ok := readPlain(fifo, 8); ok || b != nil {
		t.Fatalf("FIFO read as %q, ok=%v", b, ok)
	}
	exact := filepath.Join(dir, "exact")
	must(t, os.WriteFile(exact, []byte("1234"), 0o600))
	if b, ok := readPlain(exact, 4); !ok || string(b) != "1234" {
		t.Fatalf("exact-cap read = %q, ok=%v", b, ok)
	}
	over := filepath.Join(dir, "over")
	must(t, os.WriteFile(over, []byte("12345"), 0o600))
	if b, ok := readPlain(over, 4); ok || b != nil {
		t.Fatalf("over-cap read as %q, ok=%v", b, ok)
	}
}
