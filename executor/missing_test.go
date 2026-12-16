package executor

import (
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"sync"
	"testing"

	"github.com/thinkseek/spawn-node/result"
)

// MissingPrograms names, sorted, every program a gate needs and does not
// find: git as configured, sh, bwrap, cargo and rustc in the gate's PATH,
// postgres and initdb in gate_pg_bin. A directory, or a file without an
// execute bit, is not a program.
func TestMissingPrograms(t *testing.T) {
	bin, pg := t.TempDir(), t.TempDir()
	exe := func(p string) {
		t.Helper()
		if err := os.WriteFile(p, []byte("#!/bin/sh\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for _, p := range []string{"sh", "bwrap", "cargo", "rustc", "git"} {
		exe(filepath.Join(bin, p))
	}
	for _, p := range []string{"postgres", "initdb"} {
		exe(filepath.Join(pg, p))
	}
	git := filepath.Join(bin, "git")
	path := "/nonexistent:" + bin
	if got := MissingPrograms(path, git, pg); got != nil {
		t.Fatalf("everything present: missing %v", got)
	}

	if err := os.Remove(filepath.Join(bin, "bwrap")); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(bin, "cargo")); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(bin, "cargo"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(filepath.Join(pg, "initdb"), 0o644); err != nil {
		t.Fatal(err)
	}
	gone := filepath.Join(bin, "no-git")
	want := []string{gone, filepath.Join(pg, "initdb"), "bwrap", "cargo"}
	if got := MissingPrograms(path, gone, pg); !reflect.DeepEqual(got, want) {
		t.Fatalf("missing %v, want %v", got, want)
	}
	e := &Executor{cfg: Config{Path: path, Git: gone, GatePGBin: pg}}
	if got := e.MissingPrograms(); !reflect.DeepEqual(got, want) {
		t.Fatalf("the executor's MissingPrograms %v, want %v", got, want)
	}

	// "" selects the default PATH and git; an absent gate_pg_bin lacks both
	// of its programs.
	absent := filepath.Join(pg, "absent")
	for _, p := range gatePGPrograms {
		if got := MissingPrograms("", "", absent); !slices.Contains(got, filepath.Join(absent, p)) {
			t.Fatalf("an absent gate_pg_bin: missing %v, want %s among them", got, p)
		}
	}
}

func TestSetGatePathsConcurrentHotSwapAndFaultReason(t *testing.T) {
	badBin, badPG := t.TempDir(), t.TempDir()
	goodBin, goodPG := t.TempDir(), t.TempDir()
	for _, p := range []string{"sh", "bwrap", "cargo", "rustc", "git"} {
		if err := os.WriteFile(filepath.Join(goodBin, p), []byte("#!/bin/sh\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for _, p := range []string{"postgres", "initdb"} {
		if err := os.WriteFile(filepath.Join(goodPG, p), []byte("#!/bin/sh\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	e := &Executor{cfg: Config{Path: badBin, Git: filepath.Join(badBin, "git"), GatePGBin: badPG}}
	if got := e.MissingPrograms(); len(got) == 0 {
		t.Fatal("expected missing programs before hot-swap")
	}

	var wg sync.WaitGroup
	for range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 50 {
				_ = e.MissingPrograms()
				_, _, _, _ = e.GatePaths()
			}
		}()
	}
	e.SetGatePaths(goodBin, goodPG, filepath.Join(goodBin, "rustup"), filepath.Join(goodBin, "git"))
	e.SetToolchainVersion("v2-hotswap")
	wg.Wait()

	if got := e.MissingPrograms(); got != nil {
		t.Fatalf("expected zero missing programs after SetGatePaths, got %v", got)
	}
	gp, pg, rh, git := e.GatePaths()
	if gp != goodBin || pg != goodPG || rh != filepath.Join(goodBin, "rustup") || git != filepath.Join(goodBin, "git") || e.toolchainVersion() != "v2-hotswap" {
		t.Fatalf("GatePaths mismatch: %q %q %q %q tc=%q", gp, pg, rh, git, e.toolchainVersion())
	}

	// Verify gateFaultReason covers wrapper_error, exit 126/127, and host_fault.
	code127, code126, code1 := 127, 126, 1
	hf := `{"v":1,"host_fault":true}`
	okVerdict := `{"v":1,"verdict":"accepted"}`
	if r := gateFaultReason(result.Meta{WrapperError: result.WrapSandboxFailed}); r != "wrapper_error:sandbox_failed" {
		t.Fatalf("wrapper_error reason = %q", r)
	}
	if r := gateFaultReason(result.Meta{ExitCode: &code127}); r != "exit_127" {
		t.Fatalf("exit 127 reason = %q", r)
	}
	if r := gateFaultReason(result.Meta{ExitCode: &code126}); r != "exit_126" {
		t.Fatalf("exit 126 reason = %q", r)
	}
	if r := gateFaultReason(result.Meta{ExitCode: &code1, VerdictRaw: &hf}); r != "host_fault" {
		t.Fatalf("host_fault reason = %q", r)
	}
	if r := gateFaultReason(result.Meta{ExitCode: &code1, VerdictRaw: &okVerdict}); r != "" {
		t.Fatalf("normal exit should not trigger fault, got %q", r)
	}
}
