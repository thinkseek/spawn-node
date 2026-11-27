package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/thinkseek/spawn-node/internal/buildinfo"
	d6cas "github.com/thinkseek/spawn-node/internal/cas"
)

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
	if err := store.Pin("active_snapshot", blob.Digest); err != nil {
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
	t.Setenv("TYPESAFE_API_KEY", envTypesafeCanary)

	canaries := []string{keyCanary, tokCanary, envTokenCanary, envDBCanary, envTypesafeCanary}
	for _, args := range [][]string{
		{"status", "--root", root},
		{"status", "--root", root, "--json"},
		{"doctor", "--root", root},
		{"doctor", "--root", root, "--json"},
	} {
		var out, errb bytes.Buffer
		_ = run(args, nil, &out, &errb)
		combined := out.String() + errb.String()
		for _, c := range canaries {
			if strings.Contains(combined, c) {
				t.Fatalf("command %v leaked secret canary %q in output:\n%s", args, c, combined)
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
