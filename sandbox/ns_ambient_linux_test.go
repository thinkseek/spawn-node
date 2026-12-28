//go:build linux

package sandbox

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Audit 51 P2-1: ambient capabilities are cleared before populate runs
// its git subprocesses, so a child spawned during populate has CapAmb 0.
func TestNamespacePopulateChildHasNoAmbientCaps(t *testing.T) {
	userNamespacesWork(t)
	root := t.TempDir()
	slot := filepath.Join(root, "g34")
	if err := os.MkdirAll(slot, 0o700); err != nil {
		t.Fatal(err)
	}
	marker := filepath.Join(root, "clone-caps")
	fakeGit := filepath.Join(root, "fake-git")
	script := fmt.Sprintf("#!/bin/sh\ngrep -E '^(CapEff|CapPrm|CapAmb|CapBnd|NoNewPrivs):' /proc/self/status > %s\nexit 1\n", marker)
	if err := os.WriteFile(fakeGit, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	plan := &Plan{
		Slot: slot, TmpfsMB: 16,
		Clone: &Clone{Git: fakeGit, Mirror: filepath.Join(root, "mirror"), Dst: "r.git",
			Heads: map[string]string{"main": strings.Repeat("a", 40)}},
		Argv: []string{"sh", "-c", "echo RAN"}, Env: []string{"PATH=/usr/bin:/bin"}, Verdict: "v",
	}
	o, s := runPlan(t, plan)
	if o.Started || o.WrapperError != ErrPopulate || strings.Contains(s, "RAN") {
		t.Fatalf("populate should fail from fake git: %+v %q", o, s)
	}
	b, err := os.ReadFile(marker)
	if err != nil {
		t.Fatalf("fake git did not run during populate: %v", err)
	}
	if !strings.Contains(string(b), "CapAmb:\t0000000000000000") {
		t.Fatalf("populate child inherited ambient capabilities:\n%s", b)
	}
}
