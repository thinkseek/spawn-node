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

const (
	accepted = "{\"v\":1,\"verdict\":\"accepted\",\"base\":\"%s\",\"candidate\":\"%s\"}\n"
	rejected = "{\"v\":1,\"verdict\":\"rejected\",\"base\":\"%s\",\"candidate\":\"%s\"}\n"
)

// The facts below are illustrative of gate.sh's lines (section 6.2); the
// Rust side asserts gate.rs::decide's class on these exact bytes, so a
// wording change lands in both repositories at once.
func outcomes(base, cand string) []outcome {
	return []outcome{
		{name: "exit0-accepted", Row: "0 + verdict accepted", Decide: "Verdict{accepted}", Strike: "reset to 0", JobNext: "done",
			Gate: fakeGate{Exit: 0, Stdout: "| gate ok\n", Stderr: "! warn\n", Verdict: sp(fmt.Sprintf(accepted, base, cand))}},
		{name: "exit0-rejected", Row: "0 + verdict rejected", Decide: "Verdict{rejected}", Strike: "reset to 0", JobNext: "M3a: fallback_local",
			Gate: fakeGate{Exit: 0, Stdout: "| scenario 012 failed\n", Verdict: sp(fmt.Sprintf(rejected, base, cand))}},
		{name: "exit0-no-verdict", Row: "0 without a verdict file", Decide: "Aborted (wrote no verdict)", Strike: "+1", JobNext: "queued on another node, else fallback_local",
			Gate: fakeGate{Exit: 0, Stdout: "| done\n"}},
		{name: "exit2", Row: "2 (a leaked command status)", Decide: "Aborted", Strike: "+1", JobNext: "queued on another node, else fallback_local",
			Gate: fakeGate{Exit: 2, Stderr: "gate.sh: line 812: jq: command not found\n"}},
		{name: "exit3", Row: "3 (setup refused)", Decide: "Aborted", Strike: "+1, node added to excluded_nodes", JobNext: "fallback_local",
			Gate: fakeGate{Exit: 3, Stderr: "gate: bwrap not found\n"}},
		{name: "exit4-base-disagrees", Row: "4 + the pair of lines", Decide: "BaseDisagrees (host_fault, evidence base_disagrees)", Strike: "+1", JobNext: "queued on another node, else fallback_local",
			Gate: fakeGate{Exit: 4, Stdout: "| base result differs from the cached one\n{\"v\":1,\"base_disagrees\":true,\"cached\":\"pass\"}\n{\"v\":1,\"base_disagrees\":true,\"now\":\"fail\"}\n"}},
		{name: "exit4-no-pair", Row: "4 without the pair", Decide: "Aborted", Strike: "+1", JobNext: "queued on another node, else fallback_local",
			Gate: fakeGate{Exit: 4, Stdout: "| base\n"}},
		{name: "exit5-no-room", Row: "5 + no_room with tmpdir", Decide: "NoRoom", Strike: "+1 (the node's budget is wrong)", JobNext: "queued, attempt not counted",
			Gate: fakeGate{Exit: 5, Stdout: "{\"v\":1,\"no_room\":true,\"tmpdir\":\"/data01/spawn-node/w/g00/t\",\"free_gb\":6,\"need_gb\":8}\n"}},
		{name: "exit5-slot-wait", Row: "5 + no_room host scenario slot", Decide: "NoRoom (slot wait)", Strike: "none", JobNext: "queued, attempt not counted",
			Gate: fakeGate{Exit: 5, Stdout: "{\"v\":1,\"no_room\":true,\"check\":\"host scenario slot\"}\n"}},
		{name: "exit5-no-fact", Row: "5 without a fact", Decide: "Aborted", Strike: "+1", JobNext: "fallback_local",
			Gate: fakeGate{Exit: 5}},
		{name: "exit6-host-fault-sandbox", Row: "6 + host_fault on sandbox", Decide: "HostFault", Strike: "+1", JobNext: "queued on another node, else fallback_local",
			Gate: fakeGate{Exit: 6, Stdout: "{\"v\":1,\"host_fault\":true,\"on\":\"sandbox\"}\n"}},
		{name: "exit6-host-fault-base", Row: "6 + host_fault on base", Decide: "HostFault (may be a validator defect)", Strike: "+1", JobNext: "fallback_local",
			Gate: fakeGate{Exit: 6, Stdout: "{\"v\":1,\"host_fault\":true,\"on\":\"base\"}\n"}},
		{name: "exit6-main-red", Row: "6 + host_fault on main with failures", Decide: "MainRed", Strike: "none", JobNext: "fallback_local",
			Gate: fakeGate{Exit: 6, Stdout: "{\"v\":1,\"host_fault\":true,\"on\":\"main\",\"failures\":[\"spawn-core::fold::refold_matches\"]}\n"}},
		{name: "exit6-cannot-judge", Row: "6 + cannot_judge", Decide: "CannotJudge", Strike: "none, node added to excluded_nodes", JobNext: "fallback_local",
			Gate: fakeGate{Exit: 6, Stdout: "{\"v\":1,\"cannot_judge\":true,\"scenario\":\"021-web-e2e\",\"why\":\"x86_64\"}\n"}},
		{name: "exit6-no-fact", Row: "6 without a fact", Decide: "Aborted", Strike: "+1", JobNext: "fallback_local",
			Gate: fakeGate{Exit: 6}},
		{name: "fact-unread-version", Row: "a fact with v other than 1", Decide: "Aborted (unread version)", Strike: "none (version skew)", JobNext: "fallback_local",
			Gate: fakeGate{Exit: 6, Stdout: "{\"v\":2,\"host_fault\":true,\"on\":\"sandbox\"}\n"}},
		{name: "exit137", Row: "128+N: the gate's shell reports a killed child", Decide: "Aborted", Strike: "+1", JobNext: "queued on another node, else fallback_local",
			Gate: fakeGate{Exit: 137, Stderr: "Killed\n"}},
		{name: "signal9", Row: "signal: the gate itself died of SIGKILL", Decide: "Aborted", Strike: "+1", JobNext: "queued on another node, else fallback_local",
			Gate: fakeGate{Kill: ip(9), Stdout: "| building\n"}},
		{name: "timed-out", Row: "timed_out (the node enforced timeout_s)", Decide: "Aborted", Strike: "+1", JobNext: "fallback_local",
			Gate: fakeGate{SleepS: 30, Stdout: "| scenario 001\n"}, Node: nodeAction{TimeoutS: 1}},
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
		h.probe.set(1<<30 + 100<<30) // far more growth than the running charges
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
		if !m.TimedOut || m.Signal == nil || *m.Signal != 15 {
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
		if (m.VerdictRaw != nil) != (o.Gate.Verdict != nil) || m.VerdictRaw != nil && *m.VerdictRaw != *o.Gate.Verdict {
			t.Fatalf("verdict: %s", o.Meta)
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
