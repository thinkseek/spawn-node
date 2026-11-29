package executor

import (
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"testing"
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
