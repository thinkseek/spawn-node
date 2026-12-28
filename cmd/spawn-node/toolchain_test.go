package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/thinkseek/spawn-node/internal/gatetoolchain"
)

const cliTestSHA = "e0076ff19ecf8c98659784ca06346e84dbf2007f4be5e9eba61f8bb04a8085ec"

func writeTestBundle(t *testing.T, tcDir, version, sha string, withMarker bool) {
	t.Helper()
	rel := filepath.Join(tcDir, "releases", version)
	for _, sub := range []string{"bin", "pg/bin", "pg/lib", "rustup"} {
		if err := os.MkdirAll(filepath.Join(rel, sub), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for _, b := range []string{"bwrap", "rustc", "cargo", "rustdoc", "node", "pnpm", "git", "jq", "python3"} {
		if err := os.WriteFile(filepath.Join(rel, "bin", b), []byte("#!/bin/sh\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for _, b := range []string{"postgres", "initdb", "pg_ctl", "psql", "createdb", "dropdb"} {
		if err := os.WriteFile(filepath.Join(rel, "pg", "bin", b), []byte("#!/bin/sh\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if withMarker {
		m := `{"version":"` + version + `","sha256":"` + sha + `","probe_sha256":"abc123","verified_at":"2026-12-16T00:00:00Z"}`
		if err := os.WriteFile(filepath.Join(rel, ".verified-"+sha), []byte(m), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink("releases/"+version, filepath.Join(tcDir, "current")); err != nil {
		t.Fatal(err)
	}
}

func TestCmdToolchainSyncAndDoctor(t *testing.T) {
	root := t.TempDir()
	tcDir := filepath.Join(root, "tc")
	writeTestBundle(t, tcDir, "v1", cliTestSHA, false)
	cfgPath := filepath.Join(root, "config.json")
	cfgJSON := `{"gate_toolchain":{"version":"v1","url":"https://example.test/v1.tar.gz","sha256":"` + cliTestSHA + `","dir":"` + tcDir + `"}}`
	_ = os.WriteFile(cfgPath, []byte(cfgJSON), 0o600)

	origEnsure, origProbe := ensureGateToolchain, probeGateToolchain
	t.Cleanup(func() { ensureGateToolchain, probeGateToolchain = origEnsure, origProbe })

	ensureGateToolchain = func(_ context.Context, s gatetoolchain.Spec, _ gatetoolchain.Options) (gatetoolchain.Status, error) {
		return gatetoolchain.Status{Ready: true, Version: s.Version, Dir: s.Dir, Downloaded: true, ProbeSHA256: "deadbeef"}, nil
	}
	probeGateToolchain = func(_ context.Context, _ string) (gatetoolchain.ProbeResult, error) {
		return gatetoolchain.ProbeResult{ProbeSHA256: "cafebabe", Output: []string{"rustc 1.95.0"}}, nil
	}

	// sync --json
	var out, errBuf bytes.Buffer
	if rc := run([]string{"toolchain", "sync", "--config", cfgPath, "--root", root, "--json"}, nil, &out, &errBuf); rc != exitOK {
		t.Fatalf("toolchain sync rc=%d stderr=%s", rc, errBuf.String())
	}
	var st gatetoolchain.Status
	if err := json.Unmarshal(out.Bytes(), &st); err != nil || !st.Ready || st.ProbeSHA256 != "deadbeef" {
		t.Fatalf("sync output = %s err=%v", out.String(), err)
	}

	// doctor --json (read-only, succeeds even without .verified marker when live probe passes)
	out.Reset()
	errBuf.Reset()
	if rc := run([]string{"toolchain", "doctor", "--config", cfgPath, "--root", root, "--json"}, nil, &out, &errBuf); rc != exitOK {
		t.Fatalf("toolchain doctor rc=%d out=%s stderr=%s", rc, out.String(), errBuf.String())
	}
	var doc toolchainDoctorReport
	if err := json.Unmarshal(out.Bytes(), &doc); err != nil || !doc.Ready || doc.ProbeSHA256 != "cafebabe" || doc.Verified {
		t.Fatalf("doctor output = %s err=%v", out.String(), err)
	}

	// doctor fails when probe fails.
	probeGateToolchain = func(context.Context, string) (gatetoolchain.ProbeResult, error) {
		return gatetoolchain.ProbeResult{}, errors.New("bwrap failed")
	}
	out.Reset()
	if rc := run([]string{"toolchain", "doctor", "--config", cfgPath, "--root", root, "--json"}, nil, &out, &errBuf); rc != exitFailure {
		t.Fatalf("expected failure rc, got %d", rc)
	}

	// Missing --config -> exitUsage.
	if rc := run([]string{"toolchain", "sync"}, nil, &out, &errBuf); rc != exitUsage {
		t.Fatalf("expected exitUsage, got %d", rc)
	}
}

func TestDoctorIncludesGateToolchainReport(t *testing.T) {
	root := t.TempDir()
	tcDir := filepath.Join(root, "tc")
	writeTestBundle(t, tcDir, "v1", cliTestSHA, false)
	cfgPath := filepath.Join(root, "config.json")
	cfgJSON := `{"work_root":"` + root + `","gate_toolchain":{"version":"v1","url":"https://example.test/v1.tar.gz","sha256":"` + cliTestSHA + `","dir":"` + tcDir + `"}}`
	_ = os.WriteFile(cfgPath, []byte(cfgJSON), 0o600)

	origBwrap, origNS := probeBwrap, probeSandboxSupported
	t.Cleanup(func() { probeBwrap, probeSandboxSupported = origBwrap, origNS })
	probeBwrap = func(context.Context, bool) bwrapReport { return bwrapReport{Found: true, Runnable: true} }
	probeSandboxSupported = func() bool { return true }

	var out, errBuf bytes.Buffer
	rc := run([]string{"doctor", "--root", root, "--config", cfgPath, "--json", "--strict"}, nil, &out, &errBuf)
	if rc != exitFailure {
		t.Fatalf("expected strict doctor failure without verified marker, got rc=%d", rc)
	}
	var rep diagnosticReport
	if err := json.Unmarshal(out.Bytes(), &rep); err != nil {
		t.Fatalf("decode doctor report: %v", err)
	}
	if rep.GateReadiness == nil || rep.GateReadiness.Toolchain == nil || rep.GateReadiness.Toolchain.Ready {
		t.Fatalf("expected unhealthy gate_readiness.toolchain, got %+v", rep.GateReadiness)
	}
	if !strings.Contains(strings.Join(rep.GateReadiness.Issues, ";"), "missing verified marker") {
		t.Fatalf("expected missing verified marker issue, got %v", rep.GateReadiness.Issues)
	}
}

func TestCmdToolchainDoctorUsesActivePushedRelease(t *testing.T) {
	root := t.TempDir()
	tcDir := filepath.Join(root, "tc")
	const pushedSHA = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	writeTestBundle(t, tcDir, "v1-seed", cliTestSHA, true)
	_ = os.Remove(filepath.Join(tcDir, "current"))
	writeTestBundle(t, tcDir, "v2-pushed", pushedSHA, true)
	cfgPath := filepath.Join(root, "config.json")
	_ = os.WriteFile(cfgPath, []byte(`{"gate_toolchain":{"version":"v1-seed","url":"https://example.test/v1.tar.gz","sha256":"`+cliTestSHA+`","dir":"`+tcDir+`"}}`), 0o600)
	origProbe := probeGateToolchain
	t.Cleanup(func() { probeGateToolchain = origProbe })
	var probed string
	probeGateToolchain = func(_ context.Context, dir string) (gatetoolchain.ProbeResult, error) {
		probed = dir
		return gatetoolchain.ProbeResult{ProbeSHA256: "cafebabe"}, nil
	}
	var out, errBuf bytes.Buffer
	if rc := run([]string{"toolchain", "doctor", "--config", cfgPath, "--root", root, "--json"}, nil, &out, &errBuf); rc != exitOK {
		t.Fatalf("doctor rc=%d out=%s err=%s", rc, out.String(), errBuf.String())
	}
	var doc toolchainDoctorReport
	if err := json.Unmarshal(out.Bytes(), &doc); err != nil || !doc.Ready || !doc.Verified || doc.Version != "v2-pushed" || len(doc.Issues) != 0 {
		t.Fatalf("doctor report = %s err=%v", out.String(), err)
	}
	if probed != filepath.Join(tcDir, "current") {
		t.Fatalf("probed dir = %q", probed)
	}
}
