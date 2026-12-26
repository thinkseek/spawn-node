package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/thinkseek/spawn-node/agentexec"
	d6cas "github.com/thinkseek/spawn-node/internal/cas"
)

func stubDoctorBwrap(t *testing.T) {
	t.Helper()
	orig := probeBwrap
	t.Cleanup(func() { probeBwrap = orig })
	probeBwrap = func(_ context.Context, runExec bool) bwrapReport {
		return bwrapReport{Found: true, Path: "/usr/bin/bwrap", Version: "test", Probed: runExec, Runnable: runExec}
	}
}

func livePassResult() *agentexec.LiveProbeResult {
	return &agentexec.LiveProbeResult{
		Status:  agentexec.LiveProbeStatusPass,
		Engines: []agentexec.LiveProbeEngineResult{{Engine: "claude", Status: agentexec.LiveProbeStatusPass}},
	}
}

func liveFailResult() *agentexec.LiveProbeResult {
	return &agentexec.LiveProbeResult{
		Status:   agentexec.LiveProbeStatusFail,
		Engines:  []agentexec.LiveProbeEngineResult{{Engine: "claude", Status: agentexec.LiveProbeStatusFail, Error: "unexpected host"}},
		Findings: []agentexec.LiveProbeFinding{{Kind: "unexpected_host", Detail: "evil.example"}},
	}
}

// Without --live-probe the hook (and therefore the capture proxy) never runs;
// with the flag the structured field and human summary are emitted.
func TestDoctorLiveProbeOptInAndJSON(t *testing.T) {
	stubDoctorBwrap(t)
	root := t.TempDir()

	calls := 0
	var gotEngines map[string]string
	orig := probeLiveProbe
	t.Cleanup(func() { probeLiveProbe = orig })
	probeLiveProbe = func(_ context.Context, engines map[string]string) *agentexec.LiveProbeResult {
		calls++
		gotEngines = engines
		return livePassResult()
	}

	var out, errb bytes.Buffer
	if code := run([]string{"doctor", "--root", root, "--json"}, nil, &out, &errb); code != exitOK {
		t.Fatalf("doctor exit=%d stderr=%s", code, errb.String())
	}
	if calls != 0 {
		t.Fatalf("live probe hook ran %d times without --live-probe", calls)
	}
	var rep diagnosticReport
	if err := json.Unmarshal(out.Bytes(), &rep); err != nil {
		t.Fatal(err)
	}
	if rep.LiveProbe != nil {
		t.Fatalf("live_probe present without flag: %+v", rep.LiveProbe)
	}

	out.Reset()
	errb.Reset()
	if code := run([]string{"doctor", "--root", root, "--live-probe", "--json"}, nil, &out, &errb); code != exitOK {
		t.Fatalf("doctor --live-probe exit=%d stderr=%s", code, errb.String())
	}
	if calls != 1 {
		t.Fatalf("hook calls=%d, want 1", calls)
	}
	if gotEngines == nil || len(gotEngines) != 0 {
		t.Fatalf("engines=%v, want empty map for configless doctor", gotEngines)
	}
	if err := json.Unmarshal(out.Bytes(), &rep); err != nil {
		t.Fatal(err)
	}
	if rep.LiveProbe == nil || rep.LiveProbe.Status != agentexec.LiveProbeStatusPass {
		t.Fatalf("live_probe missing/wrong: %+v", rep.LiveProbe)
	}

	out.Reset()
	errb.Reset()
	if code := run([]string{"doctor", "--root", root, "--live-probe"}, nil, &out, &errb); code != exitOK {
		t.Fatalf("text doctor exit=%d stderr=%s", code, errb.String())
	}
	if !strings.Contains(out.String(), "live_probe: status=pass") {
		t.Fatalf("text summary missing:\n%s", out.String())
	}

	// status never accepts the doctor-only flag.
	out.Reset()
	errb.Reset()
	if code := run([]string{"status", "--live-probe"}, nil, &out, &errb); code != exitUsage {
		t.Fatalf("status --live-probe exit=%d, want usage", code)
	}
}

// --strict fails only when the probe reports failure; without --strict a
// failed probe is reported but does not change the exit code.
func TestDoctorLiveProbeStrictExit(t *testing.T) {
	stubDoctorBwrap(t)
	root := healthyDoctorRoot(t)

	orig := probeLiveProbe
	t.Cleanup(func() { probeLiveProbe = orig })

	probeLiveProbe = func(context.Context, map[string]string) *agentexec.LiveProbeResult {
		return liveFailResult()
	}
	var out, errb bytes.Buffer
	if code := run([]string{"doctor", "--root", root, "--live-probe"}, nil, &out, &errb); code != exitOK {
		t.Fatalf("non-strict failed probe exit=%d, want 0; stderr=%s", code, errb.String())
	}
	if code := run([]string{"doctor", "--root", root, "--strict", "--live-probe"}, nil, &out, &errb); code != exitFailure {
		t.Fatalf("strict failed probe exit=%d, want %d; out=%s", code, exitFailure, out.String())
	}

	probeLiveProbe = func(context.Context, map[string]string) *agentexec.LiveProbeResult {
		return livePassResult()
	}
	out.Reset()
	errb.Reset()
	if code := run([]string{"doctor", "--root", root, "--strict", "--live-probe"}, nil, &out, &errb); code != exitOK {
		t.Fatalf("strict passing probe exit=%d, want 0; stderr=%s\nout=%s", code, errb.String(), out.String())
	}
}

// The probe is config-driven, never touches the herdr UDS, and receives the
// same engine set as agent readiness.
func TestDoctorLiveProbeConfigEnginesIsolatedFromHerdr(t *testing.T) {
	stubDoctorBwrap(t)
	root := t.TempDir()
	t.Setenv("SPAWN_KEEP_AGENT_SOCKET", "")

	cfgPath := filepath.Join(root, "node.json")
	cfg := `{
	  "work_root": "` + root + `",
	  "herdr_socket": "` + filepath.Join(root, "no-herdr", "default.sock") + `",
	  "agent_engines": {"claude": "/usr/bin/claude"},
	  "capacities_total": {"agent_codex": 1}
	}`
	if err := os.WriteFile(cfgPath, []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}

	origHerdr, origEngine, origProbe := probeHerdr, probeEngine, probeLiveProbe
	t.Cleanup(func() {
		probeHerdr = origHerdr
		probeEngine = origEngine
		probeLiveProbe = origProbe
	})
	probeHerdr = func(context.Context, string) agentexec.HerdrProbeResult {
		return agentexec.HerdrProbeResult{OK: true, Generation: 1}
	}
	probeEngine = func(_ context.Context, eng, bin string) agentexec.EngineProbeResult {
		return agentexec.EngineProbeResult{Engine: eng, OK: true, Binary: bin}
	}
	var got map[string]string
	probeLiveProbe = func(_ context.Context, engines map[string]string) *agentexec.LiveProbeResult {
		got = engines
		return livePassResult()
	}

	var out, errb bytes.Buffer
	if code := run([]string{"doctor", "--root", root, "--config", cfgPath, "--live-probe"}, nil, &out, &errb); code != exitOK {
		t.Fatalf("exit=%d stderr=%s out=%s", code, errb.String(), out.String())
	}
	if got == nil {
		t.Fatal("probe hook did not receive engine set")
	}
	if got["claude"] != "/usr/bin/claude" || got["codex"] != "" {
		t.Fatalf("engine map=%+v, want claude and codex", got)
	}
}

// The flag must not exist on the run/heartbeat dispatch entry point.
func TestDoctorLiveProbeAbsentFromRunHelp(t *testing.T) {
	var out, errb bytes.Buffer
	if code := run([]string{"run", "--help"}, nil, &out, &errb); code != exitOK {
		t.Fatalf("run --help exit=%d stderr=%s", code, errb.String())
	}
	if strings.Contains(out.String(), "live-probe") {
		t.Fatalf("run help must not advertise live-probe:\n%s", out.String())
	}
}

// healthyDoctorRoot creates a CAS store so the non-live doctor baseline is
// healthy and strict exit can be attributed to the live probe alone.
func healthyDoctorRoot(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	store, err := d6cas.Open(filepath.Join(root, "cas"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.PutBlob(d6cas.NSBlob, bytes.NewReader([]byte("probe seed"))); err != nil {
		t.Fatal(err)
	}
	return root
}
