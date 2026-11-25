package executor

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"flag"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/thinkseek/spawn-node/leases"
	"github.com/thinkseek/spawn-node/proto"
)

var update = flag.Bool("update", false, "rewrite testdata/node-protocol-v1/gate-outcomes and MANIFEST.sha256")

// outcome is one row of section 6.2 as a golden fixture: what the fake
// gate does, what the node does to it, the class gate.rs::decide must
// return (checked by the Rust side), and the exact metadata line and log
// the Go node produces from it.
type outcome struct {
	Row      string     `json:"row"`
	Decide   string     `json:"decide"`
	Strike   string     `json:"strike"`
	JobNext  string     `json:"job_next"`
	Gate     fakeGate   `json:"gate"`
	Node     nodeAction `json:"node"`
	Meta     string     `json:"meta"`
	Log      string     `json:"log"`
	name     string
	extraEnv map[string]string
}

type nodeAction struct {
	TimeoutS int64  `json:"timeout_s"`
	Kill     string `json:"kill"`    // "", self_fenced, tmpfs_budget_exceeded
	Corrupt  bool   `json:"corrupt"` // every transfer of the controller pack is corrupt
	Requires string `json:"requires"`
}

func sp(s string) *string { return &s }
func ip(i int) *int       { return &i }

// The gate's own lines, as scripts/rsi/gate.sh (main a2f1ab397) prints
// them: its timing line (gate_times) and the stage line that closes a run.
const (
	gateTime  = "| gate time: base 141 s (2 scenario runs, 19 results from the cache), candidate 0 s, setup 244 s (exports, socket scan, static checks), total 385 s\n"
	basePair  = "| == base: 011.sh\n| 011: covered within 10 s, delivered within 30 s, no churn\n| 011.sh exited 1, then 0 on the base: a harness error, not a verdict; the gate aborts\n| stage gate aborted 66871ms base: 011.sh again (unsolved needs two runs that agree)\n"
	sandboxNo = "bwrap: Creating new namespace failed: No space left on device: a host fault, not a verdict on the candidate"
)

// fact is a gate.sh fact or verdict line (one JSON line): written to
// $SPAWN_GATE_VERDICT, and echoed as the last line of stdout after head,
// exactly as gate.sh's verdict, host_fault, main_red, cannot_judge and
// no_room do. gate.rs::decide reads it only from the verdict file.
func fact(head, line string) fakeGate {
	return fakeGate{Stdout: head + line + "\n", Verdict: sp(line + "\n")}
}

func withExit(g fakeGate, code int) fakeGate { g.Exit = code; return g }

// outcomes are the rows of section 6.2. Every fact is in gate.sh's own
// shape (scripts/rsi/gate.sh at main a2f1ab397: verdict(), host_fault(),
// main_red(), cannot_judge(), slot_no_room(), the no_room check and the
// base's pair), and each row's Decide is what gate.rs::decide (same commit)
// returns on these exact bytes: the Rust side asserts it, so a change of
// wording lands in both repositories at once.
func outcomes(base, cand string) []outcome {
	commits := fmt.Sprintf(`"base":"%s","candidate":"%s"}`, base, cand)
	accepted := `{"v":1,"verdict":"accepted",` + commits
	rejected := `{"v":1,"verdict":"rejected","reason":"012.sh: unsolved on the candidate, solved on the base",` + commits
	return []outcome{
		{name: "exit0-accepted", Row: "0 + verdict accepted", Decide: "Verdict{accepted}", Strike: "reset to 0", JobNext: "done",
			Gate: withStderr(fact(gateTime+"| stage gate accepted 385012ms total\n", accepted), "warning: unused variable `n`\n")},
		{name: "exit0-rejected", Row: "0 + verdict rejected", Decide: "Verdict{rejected}", Strike: "reset to 0", JobNext: "M3a: fallback_local",
			Gate: fact("| == candidate: 012.sh\n"+gateTime+"| stage gate rejected 385012ms total\n", rejected)},
		{name: "exit0-no-verdict", Row: "0 without a verdict file", Decide: "Aborted (wrote no verdict)", Strike: "+1", JobNext: "queued on another node, else fallback_local",
			Gate: fakeGate{Exit: 0, Stdout: "| done\n"}},
		{name: "exit2", Row: "2 (a leaked command status)", Decide: "Aborted", Strike: "+1", JobNext: "queued on another node, else fallback_local",
			Gate: fakeGate{Exit: 2, Stderr: "gate.sh: line 812: jq: command not found\n"}},
		{name: "exit3", Row: "3 (setup refused)", Decide: "Aborted", Strike: "+1, node added to excluded_nodes", JobNext: "fallback_local",
			Gate: fakeGate{Exit: 3, Stderr: "gate: bwrap is required to run candidate code\n"}},
		{name: "exit4-base-disagrees", Row: "4 + the pair of lines", Decide: "BaseDisagrees (host_fault, evidence base_disagrees)", Strike: "+1", JobNext: "queued on another node, else fallback_local",
			Gate: fakeGate{Exit: 4, Stdout: basePair + gateTime}},
		{name: "exit4-no-pair", Row: "4 without the pair", Decide: "Aborted", Strike: "+1", JobNext: "queued on another node, else fallback_local",
			Gate: fakeGate{Exit: 4, Stdout: "| 011.sh: the gate could not run it on the base; the gate aborts\n" + gateTime}},
		{name: "exit5-no-room", Row: "5 + no_room with tmpdir", Decide: "NoRoom", Strike: "+1 (the node's budget is wrong)", JobNext: "queued, attempt not counted",
			Gate: withExit(fact("", `{"v":1,"no_room":true,"free_kb":6291456,"min_gb":8,"tmpdir":"/data01/spawn-node/w/g00/t"}`), 5)},
		{name: "exit5-slot-wait", Row: "5 + no_room host scenario slot", Decide: "NoRoom (slot wait)", Strike: "none", JobNext: "queued, attempt not counted",
			Gate: withExit(fact(gateTime+"| stage gate no_room 600512ms total\n| 011.sh: gave up waiting for a host scenario slot after 10.0 min (all 4 taken, shared by every gate on this host)\n",
				`{"v":1,"no_room":true,"check":"host scenario slot","waited_ms":600000,"budget":4,"scenario":"011.sh",`+commits), 5)},
		{name: "exit5-no-fact", Row: "5 without a fact", Decide: "Aborted", Strike: "+1", JobNext: "fallback_local",
			Gate: fakeGate{Exit: 5}},
		{name: "exit6-host-fault-sandbox", Row: "6 + host_fault on sandbox", Decide: "HostFault", Strike: "+1", JobNext: "queued on another node, else fallback_local",
			Gate: withExit(fact(gateTime+"| stage gate host_fault 5012ms total\n",
				`{"v":1,"host_fault":true,"scenario":"011.sh","on":"sandbox","runs":"never started","reason":"`+sandboxNo+`","evidence":"sandbox_never_started","tree":"candidate",`+commits), 6)},
		{name: "exit6-host-fault-base", Row: "6 + host_fault on base", Decide: "HostFault (may be a validator defect)", Strike: "+1", JobNext: "fallback_local",
			Gate: withExit(fact(gateTime+"| stage gate host_fault 66871ms total\n",
				`{"v":1,"host_fault":true,"scenario":"011.sh","on":"base","runs":"2","reason":"011.sh exited 2 on the base, before any candidate code ran: a host or harness fault, not a verdict on the candidate",`+commits), 6)},
		{name: "exit6-main-red", Row: "6 + host_fault on main with failures", Decide: "MainRed", Strike: "none", JobNext: "fallback_local",
			Gate: withExit(fact(gateTime+"| stage gate host_fault 120044ms total\n",
				`{"v":1,"host_fault":true,"scenario":"check-tests.sh","on":"main","runs":"1, then 1","reason":"check-tests.sh fails on the base twice (1, then 1), with the same failing tests: main is red on it, not a verdict on the candidate","failures":[{"test":"spawn-core::fold::refold_matches","message":"assertion failed: left == right"}],`+commits), 6)},
		{name: "exit6-cannot-judge", Row: "6 + cannot_judge", Decide: "CannotJudge", Strike: "none, node added to excluded_nodes", JobNext: "fallback_local",
			Gate: withExit(fact(gateTime+"| stage gate cannot_judge 1203ms total\n",
				`{"v":1,"cannot_judge":true,"scenario":"021-web-e2e.sh","runs":"none: a prerequisite is missing","prerequisite":"x86_64",`+commits), 6)},
		{name: "exit6-no-fact", Row: "6 without a fact", Decide: "Aborted", Strike: "+1", JobNext: "fallback_local",
			Gate: fakeGate{Exit: 6}},
		{name: "fact-unread-version", Row: "a fact with v other than 1", Decide: "Aborted (unread version)", Strike: "none (version skew)", JobNext: "fallback_local",
			Gate: withExit(fact(gateTime+"| stage gate host_fault 5012ms total\n",
				`{"v":2,"host_fault":true,"scenario":"011.sh","on":"sandbox","runs":"never started","reason":"`+sandboxNo+`","evidence":"sandbox_never_started","tree":"candidate",`+commits), 6)},
		{name: "exit137", Row: "128+N: the gate's shell reports a killed child", Decide: "Aborted", Strike: "+1", JobNext: "queued on another node, else fallback_local",
			Gate: fakeGate{Exit: 137, Stderr: "Killed\n"}},
		{name: "signal9", Row: "signal: the gate itself died of SIGKILL", Decide: "Aborted", Strike: "+1", JobNext: "queued on another node, else fallback_local",
			Gate: fakeGate{Kill: ip(9), Stdout: "| building\n"}},
		// The gate wrote a verdict file and then hung: the node killed it,
		// so the metadata carries no verdict (verdict_raw null).
		{name: "timed-out", Row: "timed_out (the node enforced timeout_s)", Decide: "Aborted", Strike: "+1", JobNext: "fallback_local",
			Gate: fakeGate{SleepS: 30, Stdout: "| scenario 001\n", Verdict: sp(accepted + "\n")}, Node: nodeAction{TimeoutS: 1}},
		{name: "wrapper-digest-mismatch", Row: "wrapper_error (the gate never started)", Decide: "none (node fault)", Strike: "+1", JobNext: "queued on another node, else fallback_local",
			Node: nodeAction{Corrupt: true}},
		{name: "wrapper-requires-not-held", Row: "wrapper_error (requires not held)", Decide: "none (node fault)", Strike: "+1", JobNext: "queued on another node, else fallback_local",
			Node: nodeAction{Requires: "registry"}},
		{name: "wrapper-tmpfs-budget", Row: "wrapper_error tmpfs_budget_exceeded (the watchdog killed it)", Decide: "none (node fault)", Strike: "+1", JobNext: "queued on another node, else fallback_local",
			Gate: fakeGate{SleepS: 30, Stdout: "| building\n"}, Node: nodeAction{Kill: "tmpfs_budget_exceeded"}},
		{name: "self-fenced", Row: "self_fenced (kept locally, never sent)", Decide: "none", Strike: "none", JobNext: "by the fence",
			Gate: fakeGate{SleepS: 30, Stdout: "| building\n"}, Node: nodeAction{Kill: "self_fenced"}},
	}
}

func withStderr(g fakeGate, s string) fakeGate { g.Stderr = s; return g }

func (h *harness) runOutcome(o *outcome, epoch uint64) {
	t := h.t
	ctl := h.controller(o.Gate, nil)
	if o.Node.Corrupt {
		h.gw.OnArtifact = func(d string, _ int, b []byte) []byte {
			if d == ctl.Digest {
				return append([]byte("corrupt"), b[7:]...)
			}
			return b
		}
		defer func() { h.gw.OnArtifact = nil }()
	}
	timeout := o.Node.TimeoutS
	if timeout == 0 {
		timeout = 7200
	}
	g := h.grant(epoch, ctl, timeout, func(g *proto.Grant) {
		if o.Node.Requires == "registry" {
			g.Requires["registry"] = strings.Repeat("e", 64)
		}
	})
	jj, err := h.exec.Start(g, h.dir(g))
	if err != nil {
		t.Fatal(err)
	}
	j := jj.(*Job)
	switch o.Node.Kill {
	case "self_fenced":
		h.waitRunning(j, h.dir(g))
		j.Cancel(leases.KillSelfFenced) // what leases does at the deadline
	case "tmpfs_budget_exceeded":
		h.waitRunning(j, h.dir(g))
		// Far more growth than every charge that can count: the running
		// job's and those of rows that ended within the post-exit grace
		// (at most every row, 20 GiB each).
		h.probe.set(1<<30 + 1<<40)
		if got := h.wd.Tick(); got == "" {
			t.Fatal("watchdog did not kill")
		}
		h.probe.set(1 << 30)
	}
	h.wait(j)
	o.Meta, o.Log = h.read(g)
}

// TestGateOutcomes: a fake gate.sh replaying each row of section 6.2
// produces exactly the stored metadata line and log of its fixture.
func TestGateOutcomes(t *testing.T) {
	h := newHarness(t)
	dir := filepath.Join(fixtureDir, "gate-outcomes")
	rows := outcomes(h.repo.Base, h.repo.Candidate)
	seen := map[string]bool{}
	for i := range rows {
		o := &rows[i]
		seen[o.name+".json"] = true
		t.Run(o.name, func(t *testing.T) {
			h.t = t
			h.runOutcome(o, uint64(i+1))
			var b bytes.Buffer
			enc := json.NewEncoder(&b)
			enc.SetEscapeHTML(false)
			enc.SetIndent("", "  ")
			if err := enc.Encode(o); err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(dir, o.name+".json")
			if *update {
				os.MkdirAll(dir, 0o755)
				if err := os.WriteFile(path, b.Bytes(), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			want, err := os.ReadFile(path)
			if err != nil {
				t.Fatalf("%v (run with -update)", err)
			}
			if !bytes.Equal(want, b.Bytes()) {
				t.Fatalf("fixture %s differs:\n got  %s\n want %s", path, b.String(), want)
			}
			checkOutcomeShape(t, o)
		})
	}
	h.t = t
	ents, _ := os.ReadDir(dir)
	for _, e := range ents {
		if !seen[e.Name()] {
			t.Errorf("stale fixture %s", e.Name())
		}
	}
	if *update {
		writeManifest(t)
	}
	checkManifest(t)
}

// checkOutcomeShape re-reads the metadata and asserts the facts the row
// is about (independently of the golden bytes).
func checkOutcomeShape(t *testing.T, o *outcome) {
	t.Helper()
	var m struct {
		ExitCode     *int    `json:"exit_code"`
		Signal       *int    `json:"signal"`
		TimedOut     bool    `json:"timed_out"`
		SelfFenced   bool    `json:"self_fenced"`
		VerdictRaw   *string `json:"verdict_raw"`
		WrapperError string  `json:"wrapper_error"`
		StdoutBytes  int     `json:"stdout_bytes"`
		LogSHA256    string  `json:"log_sha256"`
		Inputs       *struct {
			ScenariosSHA256 string `json:"scenarios_sha256"`
		} `json:"inputs"`
	}
	if err := proto.ValidateJSON([]byte(o.Meta)); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal([]byte(o.Meta), &m); err != nil {
		t.Fatal(err)
	}
	if s := sha256.Sum256([]byte(o.Log)); fmt.Sprintf("%x", s) != m.LogSHA256 {
		t.Fatal("log_sha256 does not cover the log")
	}
	switch o.name {
	case "signal9":
		if m.Signal == nil || *m.Signal != 9 || m.ExitCode != nil {
			t.Fatalf("signal row: %s", o.Meta)
		}
	case "timed-out":
		// The gate wrote a verdict before it hung; the node killed it, so
		// no verdict is reported.
		if !m.TimedOut || m.Signal == nil || *m.Signal != 15 || m.VerdictRaw != nil || o.Gate.Verdict == nil {
			t.Fatalf("timed_out row: %s", o.Meta)
		}
	case "self-fenced":
		if !m.SelfFenced || m.WrapperError != "" {
			t.Fatalf("self_fenced row: %s", o.Meta)
		}
	case "wrapper-digest-mismatch":
		if m.WrapperError != "digest_mismatch" || m.ExitCode != nil || m.Signal != nil || o.Log != "" {
			t.Fatalf("wrapper row: %s", o.Meta)
		}
	case "wrapper-requires-not-held":
		if m.WrapperError != "requires_not_held" || m.ExitCode != nil {
			t.Fatalf("wrapper row: %s", o.Meta)
		}
	case "wrapper-tmpfs-budget":
		if m.WrapperError != "tmpfs_budget_exceeded" || m.Signal == nil {
			t.Fatalf("watchdog row: %s", o.Meta)
		}
	default:
		if m.ExitCode == nil || *m.ExitCode != o.Gate.Exit || m.WrapperError != "" {
			t.Fatalf("exit row: %s", o.Meta)
		}
		// The verdict file is read whatever the exit status: a fact of
		// exit 4, 5 or 6 is in verdict_raw, never only on stdout.
		if (m.VerdictRaw != nil) != (o.Gate.Verdict != nil) || m.VerdictRaw != nil && *m.VerdictRaw != *o.Gate.Verdict {
			t.Fatalf("verdict: %s", o.Meta)
		}
		if o.Gate.Verdict != nil && !strings.HasSuffix(o.Gate.Stdout, *o.Gate.Verdict) {
			t.Fatalf("the fact is not echoed as stdout's last line, as gate.sh does: %q", o.Gate.Stdout)
		}
		if o.Log != o.Gate.Stdout+o.Gate.Stderr || m.StdoutBytes != len(o.Gate.Stdout) {
			t.Fatalf("log %q", o.Log)
		}
		if m.Inputs == nil || m.Inputs.ScenariosSHA256 != goldenScenario {
			t.Fatalf("inputs: %s", o.Meta)
		}
	}
}

func fixtureFiles(t *testing.T) map[string][]byte {
	files := map[string][]byte{}
	err := filepath.WalkDir(fixtureDir, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		rel, _ := filepath.Rel(fixtureDir, p)
		rel = filepath.ToSlash(rel)
		if rel == "MANIFEST.sha256" {
			return nil
		}
		b, err := os.ReadFile(p)
		files[rel] = b
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return files
}

func manifestOf(files map[string][]byte) []byte {
	names := make([]string, 0, len(files))
	for n := range files {
		names = append(names, n)
	}
	sort.Strings(names)
	var b bytes.Buffer
	for _, n := range names {
		fmt.Fprintf(&b, "%x  %s\n", sha256.Sum256(files[n]), n)
	}
	return b.Bytes()
}

func writeManifest(t *testing.T) {
	if err := os.WriteFile(filepath.Join(fixtureDir, "MANIFEST.sha256"), manifestOf(fixtureFiles(t)), 0o644); err != nil {
		t.Fatal(err)
	}
}

// checkManifest: MANIFEST.sha256 covers every fixture file, gate-outcomes
// included, byte for byte.
func checkManifest(t *testing.T) {
	got, err := os.ReadFile(filepath.Join(fixtureDir, "MANIFEST.sha256"))
	if err != nil {
		t.Fatal(err)
	}
	if want := manifestOf(fixtureFiles(t)); !bytes.Equal(got, want) {
		t.Fatalf("MANIFEST.sha256 does not match the fixture files (run go test ./executor -run TestGateOutcomes -update)")
	}
}

// TestFactsInVerdictRaw: every row whose gate states a fact with a
// non-zero exit (4, 5, 6, an unread version) carries it in the stored
// metadata's verdict_raw, byte for byte as the gate wrote it to
// $SPAWN_GATE_VERDICT, which is the only place gate.rs::decide reads it;
// and no row the node killed carries a verdict.
func TestFactsInVerdictRaw(t *testing.T) {
	facts := map[string]bool{"exit5-no-room": true, "exit5-slot-wait": true, "exit6-host-fault-sandbox": true,
		"exit6-host-fault-base": true, "exit6-main-red": true, "exit6-cannot-judge": true, "fact-unread-version": true}
	killed := map[string]bool{"timed-out": true, "self-fenced": true, "wrapper-tmpfs-budget": true}
	n := 0
	for _, o := range outcomes(strings.Repeat("b", 40), strings.Repeat("c", 40)) {
		b, err := os.ReadFile(filepath.Join(fixtureDir, "gate-outcomes", o.name+".json"))
		if err != nil {
			t.Fatal(err)
		}
		var stored outcome
		if err := json.Unmarshal(b, &stored); err != nil {
			t.Fatal(err)
		}
		var m struct {
			ExitCode   *int    `json:"exit_code"`
			VerdictRaw *string `json:"verdict_raw"`
		}
		if err := json.Unmarshal([]byte(stored.Meta), &m); err != nil {
			t.Fatal(err)
		}
		switch {
		case facts[o.name]:
			n++
			if m.ExitCode == nil || *m.ExitCode == 0 || m.VerdictRaw == nil || stored.Gate.Verdict == nil || *m.VerdictRaw != *stored.Gate.Verdict {
				t.Errorf("%s: a fact with a non-zero exit is not in verdict_raw: %s", o.name, stored.Meta)
			}
			if !strings.HasPrefix(*m.VerdictRaw, `{"v":`) || strings.Count(*m.VerdictRaw, "\n") != 1 {
				t.Errorf("%s: not one gate.sh fact line: %q", o.name, *m.VerdictRaw)
			}
		case killed[o.name]:
			if m.VerdictRaw != nil {
				t.Errorf("%s: the node killed it, yet it carries a verdict: %s", o.name, stored.Meta)
			}
		}
	}
	if n != len(facts) {
		t.Fatalf("%d of %d fact rows checked", n, len(facts))
	}
}
