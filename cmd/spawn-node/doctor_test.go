package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/thinkseek/spawn-node/agentexec"
	"github.com/thinkseek/spawn-node/internal/buildinfo"
	d6cas "github.com/thinkseek/spawn-node/internal/cas"
)

func strconvQuote(s string) string { return strconv.Quote(s) }

func TestStatusAndDoctorMissingCASStayReadOnly(t *testing.T) {
	root := t.TempDir()
	missingCAS := filepath.Join(root, "cas")

	origProbe := probeBwrap
	t.Cleanup(func() { probeBwrap = origProbe })
	probeBwrap = func(_ context.Context, runExec bool) bwrapReport {
		return bwrapReport{
			Found:    true,
			Path:     "/usr/bin/bwrap",
			Version:  "bubblewrap 0.9.0",
			Probed:   runExec,
			Runnable: runExec,
		}
	}

	var out, errb bytes.Buffer
	if code := run([]string{"status", "--root", root, "--json"}, nil, &out, &errb); code != exitOK {
		t.Fatalf("status --json exit=%d stderr=%s", code, errb.String())
	}
	if _, err := os.Lstat(missingCAS); !os.IsNotExist(err) {
		t.Fatalf("status created missing CAS dir %s", missingCAS)
	}

	var rep diagnosticReport
	if err := json.Unmarshal(out.Bytes(), &rep); err != nil {
		t.Fatalf("decode status JSON: %v\n%s", err, out.String())
	}
	if rep.Mode != "status" || rep.Build.Version != buildinfo.Version || rep.Build.GoVersion != runtime.Version() {
		t.Fatalf("unexpected build/mode: %+v", rep)
	}
	if rep.CAS.Exists || rep.CAS.Initialized || rep.CAS.Healthy || rep.Healthy {
		t.Fatalf("missing CAS should not report initialized/healthy: %+v", rep)
	}
	if rep.Sandbox.Bwrap.Probed {
		t.Fatalf("status should not run exec probe")
	}

	// doctor --strict on missing CAS returns exitFailure and still does not create CAS dir.
	out.Reset()
	errb.Reset()
	if code := run([]string{"doctor", "--root", root, "--strict"}, nil, &out, &errb); code != exitFailure {
		t.Fatalf("doctor --strict on missing CAS = %d, want %d\nout=%s\nerr=%s", code, exitFailure, out.String(), errb.String())
	}
	if _, err := os.Lstat(missingCAS); !os.IsNotExist(err) {
		t.Fatalf("doctor created missing CAS dir %s", missingCAS)
	}
	if !strings.Contains(out.String(), "mode: doctor") || !strings.Contains(out.String(), "healthy: false") {
		t.Fatalf("unexpected doctor text output:\n%s", out.String())
	}
}

func TestDoctorHealthyCASAndCounts(t *testing.T) {
	root := t.TempDir()
	casDir := filepath.Join(root, "cas-custom")
	store, err := d6cas.Open(casDir)
	if err != nil {
		t.Fatalf("Open CAS: %v", err)
	}
	if _, err := store.PutBlob(d6cas.NSBlob, bytes.NewReader([]byte("small object"))); err != nil {
		t.Fatal(err)
	}
	large := bytes.Repeat([]byte("A"), d6cas.ChunkMax+64)
	blob, err := store.PutBlob(d6cas.NSBlob, bytes.NewReader(large))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(store.PinsDir(), "active_snapshot"), []byte(blob.Digest.String()+"\n"), 0o444); err != nil {
		t.Fatal(err)
	}

	origProbe := probeBwrap
	t.Cleanup(func() { probeBwrap = origProbe })
	probeBwrap = func(_ context.Context, runExec bool) bwrapReport {
		return bwrapReport{
			Found:    true,
			Path:     "/usr/bin/bwrap",
			Version:  "bubblewrap test",
			Probed:   runExec,
			Runnable: runExec,
		}
	}

	var out, errb bytes.Buffer
	if code := run([]string{"doctor", "--root", root, "--cas", casDir, "--json", "--strict"}, nil, &out, &errb); code != exitOK {
		t.Fatalf("doctor --strict exit=%d stderr=%s\nout=%s", code, errb.String(), out.String())
	}

	var rep diagnosticReport
	if err := json.Unmarshal(out.Bytes(), &rep); err != nil {
		t.Fatalf("unmarshal JSON: %v", err)
	}
	if !rep.Healthy || !rep.CAS.Healthy || !rep.CAS.Initialized || !rep.CAS.MarkerValid {
		t.Fatalf("expected healthy report: %+v", rep)
	}
	if rep.CAS.ObjectCount < 2 || rep.CAS.ChunkIndexCount != 1 || rep.CAS.PinCount != 1 {
		t.Fatalf("unexpected counts: %+v", rep.CAS)
	}
	if !rep.Sandbox.Bwrap.Probed || !rep.Sandbox.Bwrap.Runnable {
		t.Fatalf("expected probed & runnable bwrap: %+v", rep.Sandbox.Bwrap)
	}
}

func TestDoctorAndStatusNeverLeakSecrets(t *testing.T) {
	root := t.TempDir()
	stateDir := filepath.Join(root, "state")
	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		t.Fatal(err)
	}
	keyCanary := "CANARY_NODE_PRIVATE_KEY_SECRET_987654"
	tokCanary := "CANARY_ENROLL_TOKEN_SECRET_123456"
	envTokenCanary := "CANARY_ENV_SERVE_TOKEN_XYZ"
	envDBCanary := "postgres://user:CANARY_DB_PASSWORD_SECRET@127.0.0.1/spawn"
	envTypesafeCanary := "CANARY_TYPESAFE_API_KEY_SECRET"

	if err := os.WriteFile(filepath.Join(stateDir, "node.key"), []byte(keyCanary), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(stateDir, "token"), []byte(tokCanary), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("SPAWN_SERVE_TOKEN", envTokenCanary)
	t.Setenv("SPAWN_DATABASE_URL", envDBCanary)
	t.Setenv("PGPASSWORD", envDBCanary)
	t.Setenv("TYPESAFE_API_KEY", envTypesafeCanary)

	cfgPath := filepath.Join(root, "node.json")
	if err := os.WriteFile(cfgPath, []byte(`{"work_root":`+strconvQuote(root)+`,"holds":{"pg":"16"}}`), 0o600); err != nil {
		t.Fatal(err)
	}

	canaries := []string{keyCanary, tokCanary, envTokenCanary, envDBCanary, envTypesafeCanary}
	for _, args := range [][]string{
		{"status", "--root", root},
		{"status", "--root", root, "--json"},
		{"doctor", "--root", root},
		{"doctor", "--root", root, "--json"},
		{"doctor", "--root", root, "--config", cfgPath, "--json"},
	} {
		var out, errb bytes.Buffer
		_ = run(args, nil, &out, &errb)
		combined := out.String() + errb.String()
		for _, c := range canaries {
			if strings.Contains(combined, c) {
				t.Fatalf("command %v leaked secret canary %q in output:\n%s", args, c, combined)
			}
		}
		if args[0] == "doctor" && args[len(args)-1] == "--json" {
			var rep diagnosticReport
			if err := json.Unmarshal(out.Bytes(), &rep); err != nil {
				t.Fatalf("unmarshal %v: %v", args, err)
			}
			if rep.ZeroDBEnv.OK || len(rep.ZeroDBEnv.ForbiddenVars) != 2 || rep.Healthy {
				t.Fatalf("expected unhealthy zero_db_env listing var names only, got %+v", rep.ZeroDBEnv)
			}
		}
	}
}

func TestStatusAndDoctorUsageAndRealBwrapProbe(t *testing.T) {
	var out, errb bytes.Buffer
	if code := run([]string{"status", "extra-arg"}, nil, &out, &errb); code != exitUsage {
		t.Fatalf("status extra-arg = %d, want %d", code, exitUsage)
	}
	out.Reset()
	errb.Reset()
	if code := run([]string{"doctor", "extra-arg"}, nil, &out, &errb); code != exitUsage {
		t.Fatalf("doctor extra-arg = %d, want %d", code, exitUsage)
	}
	out.Reset()
	errb.Reset()
	if code := run([]string{"--help"}, nil, &out, &errb); code != exitOK {
		t.Fatalf("--help = %d, want %d", code, exitOK)
	}
	if !strings.Contains(out.String(), "spawn-node status") || !strings.Contains(out.String(), "spawn-node doctor") {
		t.Fatalf("--help missing status/doctor:\n%s", out.String())
	}

	// Real host bwrap smoke test (without mocking probeBwrap).
	root := t.TempDir()
	out.Reset()
	errb.Reset()
	if code := run([]string{"doctor", "--root", root, "--json"}, nil, &out, &errb); code != exitOK {
		t.Fatalf("real host doctor --json exit=%d stderr=%s", code, errb.String())
	}
	var rep diagnosticReport
	if err := json.Unmarshal(out.Bytes(), &rep); err != nil {
		t.Fatalf("real host doctor JSON: %v", err)
	}
	if rep.Sandbox.Bwrap.Found && rep.Sandbox.Bwrap.Version != "" {
		if !rep.Sandbox.Bwrap.Probed {
			t.Fatalf("expected doctor to probe found runnable bwrap: %+v", rep.Sandbox.Bwrap)
		}
	} else if !rep.Sandbox.Bwrap.Found {
		if rep.Sandbox.Bwrap.Probed || rep.Sandbox.Bwrap.Error == "" {
			t.Fatalf("expected missing bwrap to have Probed=false and non-empty Error: %+v", rep.Sandbox.Bwrap)
		}
	}

	t.Run("missing bwrap on empty PATH", func(t *testing.T) {
		t.Setenv("PATH", "")
		out.Reset()
		errb.Reset()
		if code := run([]string{"doctor", "--root", root, "--json"}, nil, &out, &errb); code != exitOK {
			t.Fatalf("doctor --json with empty PATH exit=%d stderr=%s", code, errb.String())
		}
		var noBwrap diagnosticReport
		if err := json.Unmarshal(out.Bytes(), &noBwrap); err != nil {
			t.Fatalf("unmarshal JSON: %v", err)
		}
		if noBwrap.Sandbox.Bwrap.Found || noBwrap.Sandbox.Bwrap.Probed || noBwrap.Sandbox.Bwrap.Error == "" {
			t.Fatalf("expected Found=false, Probed=false, Error!=empty: %+v", noBwrap.Sandbox.Bwrap)
		}
	})
}

func makeStubExec(t *testing.T, dir, name string) {
	t.Helper()
	p := filepath.Join(dir, name)
	body := "#!/bin/sh\nexit 0\n"
	if name == "bwrap" {
		body = "#!/bin/sh\nif [ \"${1:-}\" = \"--version\" ]; then echo \"bubblewrap stub\"; exit 0; fi\nexit 0\n"
	}
	if err := os.WriteFile(p, []byte(body), 0o755); err != nil {
		t.Fatal(err)
	}
}

func TestDoctorConfigM2ReadinessHealthyAndUnhealthy(t *testing.T) {
	root := t.TempDir()
	workRoot := filepath.Join(root, "work")
	if err := os.MkdirAll(workRoot, 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := d6cas.Open(filepath.Join(root, "cas")); err != nil {
		t.Fatal(err)
	}
	stateDir := filepath.Join(root, "state")
	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{"node.key", "primary.pub"} {
		if err := os.WriteFile(filepath.Join(stateDir, f), []byte("ok"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	// A spec the daemon can merge (doctor checks it as daemon.Run does).
	enrolledSpec := `{"v":1,"name":"n252","cell_id":"c0","labels":["linux"],"resources_total":{"cores":8,"mem_mb":16000,"disk_mb":100000},"capacities_total":{"gate_sandbox":2},"tmpfs_budget_mb":65536,"holds":{"pg":"16"}}`
	if err := os.WriteFile(filepath.Join(stateDir, "spec.json"), []byte(enrolledSpec), 0o600); err != nil {
		t.Fatal(err)
	}
	pgBin := filepath.Join(root, "pgbin")
	if err := os.MkdirAll(pgBin, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, b := range []string{"initdb", "pg_ctl", "postgres", "psql", "createdb", "dropdb"} {
		makeStubExec(t, pgBin, b)
	}
	gateBin := filepath.Join(root, "gatebin")
	if err := os.MkdirAll(gateBin, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, tool := range []string{"sh", "git", "bwrap", "cargo", "rustc", "rustdoc", "node", "pnpm"} {
		makeStubExec(t, gateBin, tool)
	}

	// Empty ambient PATH ensures bwrap & tools resolve cleanly via config gate_path.
	t.Setenv("PATH", "")

	cfg := map[string]any{
		"work_root":             workRoot,
		"forbid_readable_paths": []string{filepath.Join(root, "pgdata")},
		"gate_pg_bin":           pgBin,
		"gate_path":             gateBin,
		"holds":                 map[string]string{"pg": "16"},
		"capacities_total":      map[string]int64{"gate_sandbox": 2},
		"tmpfs_budget_mb":       65536,
		"sandbox":               "namespace",
	}
	cfgBytes, _ := json.Marshal(cfg)
	cfgPath := filepath.Join(root, "config.json")
	if err := os.WriteFile(cfgPath, cfgBytes, 0o600); err != nil {
		t.Fatal(err)
	}

	var out, errb bytes.Buffer
	if code := run([]string{"doctor", "--root", root, "--config", cfgPath, "--json", "--strict"}, nil, &out, &errb); code != exitOK {
		t.Fatalf("healthy config doctor --strict exit=%d stderr=%s out=%s", code, errb.String(), out.String())
	}
	var rep diagnosticReport
	if err := json.Unmarshal(out.Bytes(), &rep); err != nil {
		t.Fatal(err)
	}
	if !rep.Healthy || !rep.ZeroDBEnv.OK || rep.GateReadiness == nil || !rep.GateReadiness.Ready {
		t.Fatalf("expected ready healthy report: %+v", rep)
	}
	if !rep.GateReadiness.GatePGOK || !rep.GateReadiness.WorkRootOK || !rep.GateReadiness.ForbidReadableOK || !rep.GateReadiness.F4BudgetOK {
		t.Fatalf("unexpected readiness flags: %+v", rep.GateReadiness)
	}
	if !rep.GateReadiness.Tools["cargo"].Found || !rep.GateReadiness.Tools["pnpm"].Found || !rep.Sandbox.Bwrap.Runnable {
		t.Fatalf("unexpected tool checks: %+v bwrap=%+v", rep.GateReadiness.Tools, rep.Sandbox.Bwrap)
	}

	// Remove psql & break F4 + forbid_readable_paths -> doctor --strict fails.
	_ = os.Remove(filepath.Join(pgBin, "psql"))
	cfg["forbid_readable_paths"] = []string{"relative/path"}
	cfg["min_free_gb"] = 128
	badBytes, _ := json.Marshal(cfg)
	if err := os.WriteFile(cfgPath, badBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	errb.Reset()
	if code := run([]string{"doctor", "--root", root, "--config", cfgPath, "--json", "--strict"}, nil, &out, &errb); code != exitFailure {
		t.Fatalf("unhealthy config doctor --strict = %d, want %d\nout=%s", code, exitFailure, out.String())
	}
	var badRep diagnosticReport
	if err := json.Unmarshal(out.Bytes(), &badRep); err != nil {
		t.Fatal(err)
	}
	if badRep.Healthy || badRep.GateReadiness == nil || badRep.GateReadiness.Ready || badRep.GateReadiness.GatePGOK || badRep.GateReadiness.ForbidReadableOK || badRep.GateReadiness.F4BudgetOK {
		t.Fatalf("expected unhealthy readiness report: %+v", badRep.GateReadiness)
	}
}

func TestDoctorAgentOnlyDarwinReadinessAndZeroSecretOutput(t *testing.T) {
	root := t.TempDir()
	casDir := filepath.Join(root, "cas")
	if _, err := d6cas.Open(casDir); err != nil {
		t.Fatalf("Open CAS: %v", err)
	}
	stateDir := filepath.Join(root, "state")
	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		t.Fatal(err)
	}
	const keyCanary = "CANARY_PRIVATE_NODE_KEY_SECRET_001"
	const apiCanary = "sk-ant-api03-CANARY_AGENT_TOKEN_002"
	if err := os.WriteFile(filepath.Join(stateDir, "node.key"), []byte(keyCanary), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("ANTHROPIC_API_KEY", apiCanary)

	origNSSup := probeSandboxSupported
	origBwrap := probeBwrap
	origHerdr := probeHerdr
	origEngine := probeEngine
	t.Cleanup(func() {
		probeSandboxSupported = origNSSup
		probeBwrap = origBwrap
		probeHerdr = origHerdr
		probeEngine = origEngine
	})

	probeSandboxSupported = func() bool { return false }
	probeBwrap = func(_ context.Context, _ bool) bwrapReport {
		return bwrapReport{Found: false, Error: "bwrap unavailable on darwin"}
	}
	probeHerdr = func(_ context.Context, sock string) agentexec.HerdrProbeResult {
		return agentexec.HerdrProbeResult{
			OK:         true,
			Socket:     sock,
			Generation: 1,
			Version:    "herdr-0.9.0",
		}
	}
	probeEngine = func(_ context.Context, engine, bin string) agentexec.EngineProbeResult {
		return agentexec.EngineProbeResult{
			Engine:  engine,
			OK:      true,
			Binary:  bin,
			Version: "claude 1.0.0",
		}
	}

	cfgBytes, _ := json.Marshal(map[string]any{
		"herdr_socket":     filepath.Join(root, "hc.sock"),
		"agent_engines":    map[string]string{"claude": "/usr/local/bin/claude"},
		"capacities_total": map[string]int64{"gate_sandbox": 0, "agent_claude": 2},
		"sandbox":          "namespace",
	})
	cfgPath := filepath.Join(root, "agent-only.json")
	if err := os.WriteFile(cfgPath, cfgBytes, 0o600); err != nil {
		t.Fatal(err)
	}

	var out, errb bytes.Buffer
	if code := run([]string{"doctor", "--root", root, "--cas", casDir, "--config", cfgPath, "--json", "--strict"}, nil, &out, &errb); code != exitOK {
		t.Fatalf("darwin agent-only doctor --strict exit=%d stderr=%s out=%s", code, errb.String(), out.String())
	}
	if strings.Contains(out.String(), keyCanary) || strings.Contains(out.String(), apiCanary) ||
		strings.Contains(errb.String(), keyCanary) || strings.Contains(errb.String(), apiCanary) {
		t.Fatalf("doctor JSON leaked secret canary:\n%s\n%s", out.String(), errb.String())
	}

	var rep diagnosticReport
	if err := json.Unmarshal(out.Bytes(), &rep); err != nil {
		t.Fatalf("decode doctor JSON: %v\n%s", err, out.String())
	}
	if !rep.Healthy || rep.GateReadiness != nil || rep.AgentReadiness == nil || !rep.AgentReadiness.Ready {
		t.Fatalf("unexpected Darwin agent readiness report: %+v", rep)
	}
	if len(rep.AgentReadiness.ReadyEngines) != 1 || rep.AgentReadiness.ReadyEngines[0] != "claude" {
		t.Fatalf("ReadyEngines = %v, want [claude]", rep.AgentReadiness.ReadyEngines)
	}

	// Plain text mode must also report agent_readiness cleanly with zero secrets.
	out.Reset()
	errb.Reset()
	if code := run([]string{"doctor", "--root", root, "--cas", casDir, "--config", cfgPath, "--strict"}, nil, &out, &errb); code != exitOK {
		t.Fatalf("text doctor --strict exit=%d stderr=%s out=%s", code, errb.String(), out.String())
	}
	text := out.String()
	if !strings.Contains(text, "healthy: true") || !strings.Contains(text, "agent_readiness: ready=true") {
		t.Fatalf("unexpected text output:\n%s", text)
	}
	if strings.Contains(text, keyCanary) || strings.Contains(text, apiCanary) {
		t.Fatalf("doctor text leaked secret canary:\n%s", text)
	}
}

func TestDoctorAgentPartialDegradationStrictFails(t *testing.T) {
	root := t.TempDir()
	casDir := filepath.Join(root, "cas")
	if _, err := d6cas.Open(casDir); err != nil {
		t.Fatalf("Open CAS: %v", err)
	}

	origNSSup := probeSandboxSupported
	origBwrap := probeBwrap
	origHerdr := probeHerdr
	origEngine := probeEngine
	t.Cleanup(func() {
		probeSandboxSupported = origNSSup
		probeBwrap = origBwrap
		probeHerdr = origHerdr
		probeEngine = origEngine
	})

	probeSandboxSupported = func() bool { return false }
	probeBwrap = func(_ context.Context, _ bool) bwrapReport { return bwrapReport{} }
	probeHerdr = func(_ context.Context, sock string) agentexec.HerdrProbeResult {
		return agentexec.HerdrProbeResult{OK: true, Socket: sock, Generation: 1, Version: "herdr-0.9.0"}
	}
	probeEngine = func(_ context.Context, engine, bin string) agentexec.EngineProbeResult {
		if engine == "agy" {
			return agentexec.EngineProbeResult{Engine: engine, OK: false, Binary: bin, Error: "binary not found"}
		}
		return agentexec.EngineProbeResult{Engine: engine, OK: true, Binary: bin, Version: "claude 1.0.0"}
	}

	cfgBytes, _ := json.Marshal(map[string]any{
		"herdr_socket":     filepath.Join(root, "hc.sock"),
		"agent_engines":    map[string]string{"claude": "/usr/local/bin/claude", "agy": "/nonexistent/agy"},
		"capacities_total": map[string]int64{"gate_sandbox": 0, "agent_claude": 2, "agent_agy": 1},
	})
	cfgPath := filepath.Join(root, "partial.json")
	if err := os.WriteFile(cfgPath, cfgBytes, 0o600); err != nil {
		t.Fatal(err)
	}

	var out, errb bytes.Buffer
	if code := run([]string{"doctor", "--root", root, "--cas", casDir, "--config", cfgPath, "--json", "--strict"}, nil, &out, &errb); code != exitFailure {
		t.Fatalf("partial degradation doctor --strict = %d, want %d\nout=%s", code, exitFailure, out.String())
	}

	var rep diagnosticReport
	if err := json.Unmarshal(out.Bytes(), &rep); err != nil {
		t.Fatalf("decode doctor JSON: %v", err)
	}
	if rep.Healthy || rep.AgentReadiness == nil || rep.AgentReadiness.Ready {
		t.Fatalf("expected unhealthy degraded agent report: %+v", rep)
	}
	if len(rep.AgentReadiness.ReadyEngines) != 1 || rep.AgentReadiness.ReadyEngines[0] != "claude" {
		t.Fatalf("ReadyEngines = %v, want [claude]", rep.AgentReadiness.ReadyEngines)
	}
	if len(rep.AgentReadiness.DegradedEngines) != 1 || rep.AgentReadiness.DegradedEngines[0] != "agy" {
		t.Fatalf("DegradedEngines = %v, want [agy]", rep.AgentReadiness.DegradedEngines)
	}
	if len(rep.AgentReadiness.Issues) == 0 {
		t.Fatalf("expected non-empty agent issues: %+v", rep.AgentReadiness)
	}
}

func TestDoctorKeepAgentStatus(t *testing.T) {
	root := t.TempDir()
	casDir := filepath.Join(root, "cas")
	if _, err := d6cas.Open(casDir); err != nil {
		t.Fatal(err)
	}
	origNS, origBwrap, origHerdr, origEngine := probeSandboxSupported, probeBwrap, probeHerdr, probeEngine
	t.Cleanup(func() {
		probeSandboxSupported, probeBwrap, probeHerdr, probeEngine = origNS, origBwrap, origHerdr, origEngine
	})
	probeSandboxSupported = func() bool { return false }
	probeBwrap = func(context.Context, bool) bwrapReport { return bwrapReport{} }
	probeHerdr = func(_ context.Context, sock string) agentexec.HerdrProbeResult {
		return agentexec.HerdrProbeResult{OK: true, Socket: sock, Generation: 1, Version: "herdr-0.9.0"}
	}
	probeEngine = func(_ context.Context, engine, bin string) agentexec.EngineProbeResult {
		return agentexec.EngineProbeResult{Engine: engine, OK: true, Binary: bin, Version: engine + " 1.0"}
	}

	sockDir, err := os.MkdirTemp("/tmp", "dk-") // ADR-012 short sun_path
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(sockDir) })
	sock := filepath.Join(sockDir, "ka.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	curMode := "connected"
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.Path != "/v1/state" {
			http.NotFound(w, r)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"mode": curMode, "epoch": 4, "held": []any{}})
	})}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close(); _ = ln.Close() })

	writeCfg := func(m map[string]any) string {
		p := filepath.Join(root, "cfg.json")
		b, _ := json.Marshal(m)
		if err := os.WriteFile(p, b, 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	runDoc := func(want int, extra ...string) (diagnosticReport, string) {
		t.Helper()
		var out, errb bytes.Buffer
		args := append([]string{"doctor", "--root", root, "--cas", casDir}, extra...)
		if code := run(args, nil, &out, &errb); code != want {
			t.Fatalf("doctor(%v) = %d want=%d stderr=%s", extra, code, want, errb.String())
		}
		var rep diagnosticReport
		if slices.Contains(extra, "--json") {
			if err := json.Unmarshal(out.Bytes(), &rep); err != nil {
				t.Fatal(err)
			}
		}
		return rep, out.String()
	}

	t.Setenv("SPAWN_KEEP_AGENT_SOCKET", "")
	cfgUnconf := writeCfg(map[string]any{"herdr_socket": filepath.Join(root, "hc.sock"), "agent_engines": map[string]string{"claude": "/bin/sh"}, "capacities_total": map[string]int64{"gate_sandbox": 0, "agent_claude": 1}})
	if rep, _ := runDoc(exitOK, "--config", cfgUnconf, "--json"); rep.KeepAgent != nil {
		t.Fatalf("expected nil KeepAgent when unconfigured, got %+v", rep.KeepAgent)
	}

	cfgKeep := writeCfg(map[string]any{"herdr_socket": filepath.Join(root, "hc.sock"), "agent_engines": map[string]string{"claude": "/bin/sh"}, "capacities_total": map[string]int64{"gate_sandbox": 0, "agent_claude": 1}, "keep_agent_socket": sock, "keep_routes": map[string]string{"claude": "claude-main"}})
	for _, wantState := range []string{"connected", "blind"} {
		curMode = wantState
		rep, _ := runDoc(exitOK, "--config", cfgKeep, "--json")
		if rep.KeepAgent == nil || rep.KeepAgent.State != wantState || rep.KeepAgent.Epoch != 4 || rep.AgentReadiness == nil || !rep.AgentReadiness.Ready {
			t.Fatalf("doctor(%s): keep=%+v readiness=%+v", wantState, rep.KeepAgent, rep.AgentReadiness)
		}
	}
	curMode = "connected"
	if rep, _ := runDoc(exitOK, "--keep-agent-socket", sock, "--json"); rep.KeepAgent == nil || rep.KeepAgent.State != "connected" || rep.KeepAgent.Socket != sock || rep.KeepAgent.Epoch != 4 {
		t.Fatalf("KeepAgent(--keep-agent-socket) = %+v", rep.KeepAgent)
	}
	curMode = "blind"
	if _, txt := runDoc(exitOK, "--config", cfgKeep); !strings.Contains(txt, "keep_agent: state=blind socket="+sock) {
		t.Fatalf("doctor text missing keep_agent:\n%s", txt)
	}
	_ = srv.Close()
	_ = ln.Close()
	if rep, _ := runDoc(exitFailure, "--config", cfgKeep, "--json", "--strict"); rep.KeepAgent == nil || rep.KeepAgent.State != "down" || rep.AgentReadiness == nil || rep.AgentReadiness.Ready {
		t.Fatalf("doctor down: keep=%+v readiness=%+v", rep.KeepAgent, rep.AgentReadiness)
	}
}

func TestDoctorGuardianPoolReport(t *testing.T) {
	t.Setenv("SPAWN_KEEP_AGENT_SOCKET", "")
	root, casDir := t.TempDir(), ""
	casDir = filepath.Join(root, "cas")
	if _, err := d6cas.Open(casDir); err != nil {
		t.Fatal(err)
	}
	origBwrap, origHerdr, origEngine := probeBwrap, probeHerdr, probeEngine
	t.Cleanup(func() { probeBwrap, probeHerdr, probeEngine = origBwrap, origHerdr, origEngine })
	probeBwrap = func(_ context.Context, r bool) bwrapReport {
		return bwrapReport{Found: true, Path: "/usr/bin/bwrap", Probed: r, Runnable: r}
	}
	probeHerdr = func(_ context.Context, s string) agentexec.HerdrProbeResult {
		return agentexec.HerdrProbeResult{OK: true, Socket: s, Generation: 1}
	}
	probeEngine = func(_ context.Context, e, c string) agentexec.EngineProbeResult {
		return agentexec.EngineProbeResult{Engine: e, OK: true, Binary: c}
	}
	fakeHome, cfgPath := filepath.Join(root, "claude-home"), filepath.Join(root, "node.json")
	if err := os.MkdirAll(fakeHome, 0o700); err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(map[string]any{
		"herdr_socket": filepath.Join(root, "hc.sock"), "agent_engines": map[string]string{"claude": "/bin/sh"},
		"agent_engine_homes": map[string]string{"claude": fakeHome}, "agent_engine_models": map[string][]string{"claude": {"claude-sonnet-4-6", "glm-5.4", "claude-opus-4-6"}},
		"capacities_total": map[string]int64{"gate_sandbox": 0, "agent_claude": 1},
		"guardian":         map[string]any{"enabled": true, "mode": "on_demand", "engine": "claude", "model": "claude-sonnet-4-6"},
	})
	if err := os.WriteFile(cfgPath, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	var out, errb bytes.Buffer
	if code := run([]string{"doctor", "--root", root, "--cas", casDir, "--config", cfgPath, "--json"}, nil, &out, &errb); code != exitOK {
		t.Fatalf("doctor json exit=%d err=%s", code, errb.String())
	}
	var rep diagnosticReport
	if err := json.Unmarshal(out.Bytes(), &rep); err != nil || rep.GuardianPool == nil || !rep.GuardianPool.Enabled || rep.GuardianPool.Mode != "on_demand" || !rep.GuardianPool.ZeroKeep || rep.GuardianPool.Primary != "claude/claude-sonnet-4-6" || len(rep.GuardianPool.Candidates) < 2 || len(rep.GuardianPool.FilteredBanned) == 0 {
		t.Fatalf("doctor guardian_pool=%+v err=%v", rep.GuardianPool, err)
	}
	out.Reset()
	if code := run([]string{"doctor", "--root", root, "--cas", casDir, "--config", cfgPath}, nil, &out, &errb); code != exitOK || !strings.Contains(out.String(), "guardian_pool: enabled=true mode=on_demand zero_keep=true primary=claude/claude-sonnet-4-6") {
		t.Fatalf("doctor text exit=%d out=%s", code, out.String())
	}
	// Runtime --keep-agent-socket override flips guardian_pool.zero_keep to false.
	out.Reset()
	errb.Reset()
	if code := run([]string{"doctor", "--root", root, "--cas", casDir, "--config", cfgPath, "--keep-agent-socket", filepath.Join(root, "keep.sock"), "--json"}, nil, &out, &errb); code != exitOK {
		t.Fatalf("doctor override exit=%d err=%s", code, errb.String())
	}
	var repKeep diagnosticReport
	if err := json.Unmarshal(out.Bytes(), &repKeep); err != nil || repKeep.GuardianPool == nil || repKeep.GuardianPool.ZeroKeep {
		t.Fatalf("doctor override guardian_pool=%+v err=%v", repKeep.GuardianPool, err)
	}
	// 0-Keep node with guardian.env.SPAWN_KEEP_AGENT_SOCKET fails doctor --strict; supplying --keep-agent-socket passes.
	badCfgPath := filepath.Join(root, "node-bad-keep.json")
	badRaw, _ := json.Marshal(map[string]any{
		"herdr_socket": filepath.Join(root, "hc.sock"), "agent_engines": map[string]string{"claude": "/bin/sh"},
		"agent_engine_homes": map[string]string{"claude": fakeHome}, "agent_engine_models": map[string][]string{"claude": {"claude-sonnet-4-6"}},
		"capacities_total": map[string]int64{"gate_sandbox": 0, "agent_claude": 1},
		"guardian":         map[string]any{"enabled": true, "mode": "on_demand", "engine": "claude", "model": "claude-sonnet-4-6", "env": map[string]string{"SPAWN_KEEP_AGENT_SOCKET": "/run/keep.sock"}},
	})
	if err := os.WriteFile(badCfgPath, badRaw, 0o600); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	errb.Reset()
	if code := run([]string{"doctor", "--root", root, "--cas", casDir, "--config", badCfgPath, "--json", "--strict"}, nil, &out, &errb); code != exitFailure {
		t.Fatalf("doctor zero-Keep bad guardian env exit=%d want=%d out=%s err=%s", code, exitFailure, out.String(), errb.String())
	}
	var repBad diagnosticReport
	if err := json.Unmarshal(out.Bytes(), &repBad); err != nil || repBad.Healthy || repBad.AgentReadiness == nil || repBad.AgentReadiness.Ready || !strings.Contains(strings.Join(repBad.AgentReadiness.Issues, "; "), "guardian:") {
		t.Fatalf("doctor zero-Keep bad guardian env rep=%+v err=%v", repBad, err)
	}
	out.Reset()
	errb.Reset()
	if code := run([]string{"doctor", "--root", root, "--cas", casDir, "--config", badCfgPath, "--keep-agent-socket", filepath.Join(root, "keep.sock"), "--json", "--strict"}, nil, &out, &errb); code != exitOK {
		t.Fatalf("doctor with --keep-agent-socket override exit=%d err=%s out=%s", code, errb.String(), out.String())
	}
	var repBadWithKeep diagnosticReport
	if err := json.Unmarshal(out.Bytes(), &repBadWithKeep); err != nil || !repBadWithKeep.Healthy || repBadWithKeep.GuardianPool == nil || repBadWithKeep.GuardianPool.ZeroKeep {
		t.Fatalf("doctor with --keep-agent-socket override rep=%+v err=%v", repBadWithKeep, err)
	}
}

func TestCertifiedBackendDescriptors(t *testing.T) {
	descs := certifiedBackendDescriptors()
	if len(descs) != 5 {
		t.Fatalf("expected 5 built-in backend descriptors, got %d: %+v", len(descs), descs)
	}
	want := []string{"acp", "claude", "codex", "pty", "t3"}
	for i, id := range want {
		if string(descs[i].ID) != id {
			t.Fatalf("backend[%d] = %q, want %q", i, descs[i].ID, id)
		}
	}
}
