package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/thinkseek/spawn-node/agentexec"
	"github.com/thinkseek/spawn-node/enroll"
	d6cas "github.com/thinkseek/spawn-node/internal/cas"
	"github.com/thinkseek/spawn-node/internal/daemon"
	"github.com/thinkseek/spawn-node/spec"
)

// doctor reports the tmpfs budget the daemon would run with: an omitted
// tmpfs_budget_mb inherits the enrolled spec's, an explicit one (0
// included) replaces it. A zero budget while gate_sandbox is offered is
// an issue (no gate reservation fits), not skipped as "unset".
func TestDoctorResolvesTmpfsBudgetThroughEnrolledSpec(t *testing.T) {
	const zeroIssue = "tmpfs_budget_mb=0 disables tmpfs reservations"
	for _, tc := range []struct {
		name       string
		enrolled   string // tmpfs_budget_mb in spec.json; "" = no spec.json
		override   *int64
		wantMB     int64
		wantSource string
		zeroIssue  bool
	}{
		{"enrolled 65536, omitted", "65536", nil, 65536, "enrolled", false},
		{"enrolled 65536, explicit 0", "65536", new(int64(0)), 0, "config", true},
		{"enrolled 65536, explicit 32768", "65536", new(int64(32768)), 32768, "config", false},
		{"enrolled 0, omitted", "0", nil, 0, "enrolled", true},
		{"enrolled 0, explicit 0", "0", new(int64(0)), 0, "config", true},
		{"enrolled 0, explicit 65536", "0", new(int64(65536)), 65536, "config", false},
		{"no spec.json, omitted", "", nil, 0, "unset", false},
		{"no spec.json, explicit 0", "", new(int64(0)), 0, "config", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			stateDir := t.TempDir()
			if tc.enrolled != "" {
				body := `{"v":1,"name":"n","cell_id":"c0","labels":["linux"],"resources_total":{"cores":1,"mem_mb":1,"disk_mb":1},"capacities_total":{"gate_sandbox":2},"tmpfs_budget_mb":` + tc.enrolled + `}`
				if err := os.WriteFile(filepath.Join(stateDir, enroll.SpecFile), []byte(body), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			cfg := &daemon.Config{TmpfsBudgetMB: tc.override, Capacities: spec.Ordered[int64]{{K: "gate_sandbox", V: 2}}}
			rep := evaluateGateReadiness("", cfg, t.TempDir(), stateDir, true, false, bwrapReport{})
			if rep.TmpfsBudgetMB != tc.wantMB || rep.TmpfsBudgetSource != tc.wantSource {
				t.Fatalf("tmpfs_budget_mb %d from %s, want %d from %s", rep.TmpfsBudgetMB, rep.TmpfsBudgetSource, tc.wantMB, tc.wantSource)
			}
			has := slices.ContainsFunc(rep.Issues, func(s string) bool { return strings.Contains(s, zeroIssue) })
			if has != tc.zeroIssue {
				t.Fatalf("zero-budget issue %v, want %v: %q", has, tc.zeroIssue, rep.Issues)
			}
			if tc.zeroIssue && rep.F4BudgetOK {
				t.Fatal("F4 budget ok with no tmpfs to reserve for a gate")
			}
		})
	}
	// Without gate_sandbox offered, a zero budget is no issue.
	rep := evaluateGateReadiness("", &daemon.Config{TmpfsBudgetMB: new(int64(0))}, t.TempDir(), t.TempDir(), true, false, bwrapReport{})
	if slices.ContainsFunc(rep.Issues, func(s string) bool { return strings.Contains(s, zeroIssue) }) {
		t.Fatalf("zero budget flagged without a gate: %q", rep.Issues)
	}
}

// An agent-only config (agent_engines, capacities_total omitted) on a node
// whose enrolled spec offers gate_sandbox still gets the gate checked: the
// daemon inherits the gate from spec.json, so a zero tmpfs budget there
// is reported.
func TestDoctorScopesIncludeEnrolledGate(t *testing.T) {
	cfg := &daemon.Config{AgentEngines: map[string]string{"claude": "/bin/sh"}}
	noSpec := t.TempDir()
	if hasGate, hasAgent := doctorScopes(cfg, noSpec); hasGate || !hasAgent {
		t.Fatalf("without spec.json: gate %v agent %v, want agent only", hasGate, hasAgent)
	}
	for _, tc := range []struct {
		gate     string
		wantGate bool
	}{{"2", true}, {"0", false}} {
		stateDir := t.TempDir()
		body := `{"v":1,"name":"n","cell_id":"c0","labels":["darwin"],"resources_total":{"cores":1,"mem_mb":1,"disk_mb":1},"capacities_total":{"gate_sandbox":` + tc.gate + `},"tmpfs_budget_mb":0}`
		if err := os.WriteFile(filepath.Join(stateDir, enroll.SpecFile), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		hasGate, hasAgent := doctorScopes(cfg, stateDir)
		if hasGate != tc.wantGate || !hasAgent {
			t.Fatalf("enrolled gate_sandbox %s: gate %v agent %v", tc.gate, hasGate, hasAgent)
		}
		if !hasGate {
			continue
		}
		rep := evaluateGateReadiness("", cfg, t.TempDir(), stateDir, true, false, bwrapReport{})
		if rep.Ready || !slices.ContainsFunc(rep.Issues, func(s string) bool { return strings.Contains(s, "tmpfs_budget_mb=0") }) {
			t.Fatalf("enrolled gate with a zero budget not flagged: %q", rep.Issues)
		}
	}
}

// An agent-only node (agent_engines, gate_sandbox 0) that inherits an
// out-of-range tmpfs_budget_mb from spec.json is unhealthy: the daemon
// checks that budget at every start, gate or no gate. In range, the same
// node is healthy.
func TestDoctorAgentOnlyChecksInheritedTmpfsBudget(t *testing.T) {
	origNSSup, origBwrap, origHerdr, origEngine := probeSandboxSupported, probeBwrap, probeHerdr, probeEngine
	t.Cleanup(func() {
		probeSandboxSupported, probeBwrap, probeHerdr, probeEngine = origNSSup, origBwrap, origHerdr, origEngine
	})
	probeSandboxSupported = func() bool { return false }
	probeBwrap = func(context.Context, bool) bwrapReport { return bwrapReport{Error: "no bwrap"} }
	probeHerdr = func(_ context.Context, sock string) agentexec.HerdrProbeResult {
		return agentexec.HerdrProbeResult{OK: true, Socket: sock, Generation: 1, Version: "herdr-0.9.0"}
	}
	probeEngine = func(_ context.Context, engine, bin string) agentexec.EngineProbeResult {
		return agentexec.EngineProbeResult{Engine: engine, OK: true, Binary: bin, Version: "claude 1.0.0"}
	}
	for _, tc := range []struct {
		budget  string
		healthy bool
	}{{"8796093022208", false}, {"8796093022207", true}, {"0", true}} {
		root := t.TempDir()
		casDir := filepath.Join(root, "cas")
		if _, err := d6cas.Open(casDir); err != nil {
			t.Fatal(err)
		}
		stateDir := filepath.Join(root, "state")
		if err := os.MkdirAll(stateDir, 0o700); err != nil {
			t.Fatal(err)
		}
		spec := `{"v":1,"name":"n","cell_id":"c0","labels":["darwin"],"resources_total":{"cores":1,"mem_mb":1,"disk_mb":1},"capacities_total":{"gate_sandbox":0,"agent_claude":2},"tmpfs_budget_mb":` + tc.budget + `}`
		if err := os.WriteFile(filepath.Join(stateDir, enroll.SpecFile), []byte(spec), 0o600); err != nil {
			t.Fatal(err)
		}
		cfgBytes, _ := json.Marshal(map[string]any{
			"herdr_socket":  filepath.Join(root, "hc.sock"),
			"agent_engines": map[string]string{"claude": "/usr/local/bin/claude"},
		})
		cfgPath := filepath.Join(root, "agent-only.json")
		if err := os.WriteFile(cfgPath, cfgBytes, 0o600); err != nil {
			t.Fatal(err)
		}
		var out, errb bytes.Buffer
		code := run([]string{"doctor", "--root", root, "--cas", casDir, "--config", cfgPath, "--json", "--strict"}, nil, &out, &errb)
		var rep diagnosticReport
		if err := json.Unmarshal(out.Bytes(), &rep); err != nil {
			t.Fatalf("budget %s: %v\n%s", tc.budget, err, out.String())
		}
		if rep.GateReadiness != nil {
			t.Fatalf("budget %s: gate readiness evaluated for an agent-only node", tc.budget)
		}
		if rep.Healthy != tc.healthy || (code == exitOK) != tc.healthy || (rep.TmpfsBudgetIssue == "") != tc.healthy {
			t.Fatalf("budget %s: healthy %v exit %d issue %q, want healthy %v", tc.budget, rep.Healthy, code, rep.TmpfsBudgetIssue, tc.healthy)
		}
	}
}

// Without --config doctor still checks the tmpfs budget the daemon would
// inherit from state/spec.json: out of range is unhealthy (non-zero exit
// with --strict), in range is not.
func TestDoctorWithoutConfigChecksEnrolledTmpfsBudget(t *testing.T) {
	origNSSup, origBwrap := probeSandboxSupported, probeBwrap
	t.Cleanup(func() { probeSandboxSupported, probeBwrap = origNSSup, origBwrap })
	probeSandboxSupported = func() bool { return true }
	probeBwrap = func(context.Context, bool) bwrapReport { return bwrapReport{Found: true, Runnable: true} }
	for _, tc := range []struct {
		budget  string
		healthy bool
	}{{"8796093022208", false}, {"65536", true}} {
		root := t.TempDir()
		if _, err := d6cas.Open(filepath.Join(root, "cas")); err != nil {
			t.Fatal(err)
		}
		stateDir := filepath.Join(root, "state")
		if err := os.MkdirAll(stateDir, 0o700); err != nil {
			t.Fatal(err)
		}
		spec := `{"v":1,"name":"n","cell_id":"c0","labels":["linux"],"resources_total":{"cores":1,"mem_mb":1,"disk_mb":1},"capacities_total":{"gate_sandbox":2},"tmpfs_budget_mb":` + tc.budget + `}`
		if err := os.WriteFile(filepath.Join(stateDir, enroll.SpecFile), []byte(spec), 0o600); err != nil {
			t.Fatal(err)
		}
		var out, errb bytes.Buffer
		code := run([]string{"doctor", "--root", root, "--json", "--strict"}, nil, &out, &errb)
		var rep diagnosticReport
		if err := json.Unmarshal(out.Bytes(), &rep); err != nil {
			t.Fatalf("budget %s: %v\n%s%s", tc.budget, err, out.String(), errb.String())
		}
		if rep.Healthy != tc.healthy || (code == exitOK) != tc.healthy || (rep.TmpfsBudgetIssue == "") != tc.healthy {
			t.Fatalf("budget %s: healthy %v exit %d issue %q, want healthy %v\n%s", tc.budget, rep.Healthy, code, rep.TmpfsBudgetIssue, tc.healthy, out.String())
		}
	}
}

// An out-of-range tmpfs_budget_mb in --config is an invalid config: doctor
// fails, as it does for any other invalid field.
func TestDoctorRejectsConfigTmpfsBudgetOutOfRange(t *testing.T) {
	root := t.TempDir()
	for _, v := range []string{"-1", "8796093022208"} {
		cfgPath := filepath.Join(root, "bad.json")
		if err := os.WriteFile(cfgPath, []byte(`{"tmpfs_budget_mb":`+v+`}`), 0o600); err != nil {
			t.Fatal(err)
		}
		var out, errb bytes.Buffer
		if code := run([]string{"doctor", "--root", root, "--config", cfgPath, "--json"}, nil, &out, &errb); code != exitFailure ||
			!strings.Contains(errb.String(), "tmpfs_budget_mb") {
			t.Fatalf("tmpfs_budget_mb %s: exit %d stderr %q", v, code, errb.String())
		}
	}
}

// Without --config, an enrolled spec offering gate_sandbox with
// tmpfs_budget_mb 0 (every gate grant refused) is a tmpfs_budget_issue:
// unhealthy, non-zero exit with --strict. 0 without the gate is fine.
func TestDoctorWithoutConfigFlagsZeroBudgetWithGate(t *testing.T) {
	origNSSup, origBwrap := probeSandboxSupported, probeBwrap
	t.Cleanup(func() { probeSandboxSupported, probeBwrap = origNSSup, origBwrap })
	probeSandboxSupported = func() bool { return true }
	probeBwrap = func(context.Context, bool) bwrapReport { return bwrapReport{Found: true, Runnable: true} }
	for _, tc := range []struct {
		gate    string
		healthy bool
	}{{"2", false}, {"0", true}} {
		root := t.TempDir()
		if _, err := d6cas.Open(filepath.Join(root, "cas")); err != nil {
			t.Fatal(err)
		}
		stateDir := filepath.Join(root, "state")
		if err := os.MkdirAll(stateDir, 0o700); err != nil {
			t.Fatal(err)
		}
		spec := `{"v":1,"name":"n","cell_id":"c0","labels":["linux"],"resources_total":{"cores":1,"mem_mb":1,"disk_mb":1},"capacities_total":{"gate_sandbox":` + tc.gate + `},"tmpfs_budget_mb":0}`
		if err := os.WriteFile(filepath.Join(stateDir, enroll.SpecFile), []byte(spec), 0o600); err != nil {
			t.Fatal(err)
		}
		var out, errb bytes.Buffer
		code := run([]string{"doctor", "--root", root, "--json", "--strict"}, nil, &out, &errb)
		var rep diagnosticReport
		if err := json.Unmarshal(out.Bytes(), &rep); err != nil {
			t.Fatalf("gate_sandbox %s: %v\n%s%s", tc.gate, err, out.String(), errb.String())
		}
		if rep.Healthy != tc.healthy || (code == exitOK) != tc.healthy || (rep.TmpfsBudgetIssue == "") != tc.healthy {
			t.Fatalf("gate_sandbox %s: healthy %v exit %d issue %q, want healthy %v", tc.gate, rep.Healthy, code, rep.TmpfsBudgetIssue, tc.healthy)
		}
		if !tc.healthy && !strings.Contains(rep.TmpfsBudgetIssue, "tmpfs_budget_mb=0") {
			t.Fatalf("issue %q", rep.TmpfsBudgetIssue)
		}
	}
}

func TestDoctorGateCapSourceAndAutoCap(t *testing.T) {
	for _, tc := range []struct {
		name, enrolled string
		gateCapMB      int64
		wantCap        int64
		wantSource     string
	}{
		{"960G auto", "983040", 0, 978944, "auto"},
		{"128G auto", "131072", 0, 126976, "auto"},
		{"unset auto", "", 0, 16384, "auto"},
		{"explicit config", "983040", 32768, 32768, "config"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			stateDir := t.TempDir()
			if tc.enrolled != "" {
				body := `{"v":1,"name":"n","cell_id":"c0","labels":["linux"],"resources_total":{"cores":1,"mem_mb":1,"disk_mb":1},"capacities_total":{"gate_sandbox":2},"tmpfs_budget_mb":` + tc.enrolled + `}`
				if err := os.WriteFile(filepath.Join(stateDir, enroll.SpecFile), []byte(body), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			cfg := &daemon.Config{GateCapMB: tc.gateCapMB, Capacities: spec.Ordered[int64]{{K: "gate_sandbox", V: 2}}}
			rep := evaluateGateReadiness("", cfg, t.TempDir(), stateDir, true, false, bwrapReport{})
			if rep.GateCapMB != tc.wantCap || rep.GateCapSource != tc.wantSource || !rep.F4BudgetOK {
				t.Fatalf("got cap=%d src=%q f4=%v, want cap=%d src=%q f4=true (issues=%v)",
					rep.GateCapMB, rep.GateCapSource, rep.F4BudgetOK, tc.wantCap, tc.wantSource, rep.Issues)
			}
		})
	}
}
