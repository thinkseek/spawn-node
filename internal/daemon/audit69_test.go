package daemon

import (
	"os"
	"path/filepath"
	"testing"
)

func TestDaemonAtomicWritersIgnorePreplantedSymlinks(t *testing.T) {
	victim := filepath.Join(t.TempDir(), "victim")
	if err := os.WriteFile(victim, []byte("KEEP-VICTIM"), 0o600); err != nil {
		t.Fatal(err)
	}
	checkVictim := func(what string) {
		t.Helper()
		b, err := os.ReadFile(victim)
		if err != nil || string(b) != "KEEP-VICTIM" {
			t.Fatalf("%s followed preplanted symlink: victim=%q (%v)", what, b, err)
		}
	}

	// Node telemetry: old fixed temp name .telemetry.tmp.
	tdir := t.TempDir()
	if err := os.Symlink(victim, filepath.Join(tdir, ".telemetry.tmp")); err != nil {
		t.Fatal(err)
	}
	n := &Node{stateDir: tdir}
	if err := n.PersistTelemetry(); err != nil {
		t.Fatalf("PersistTelemetry: %v", err)
	}
	checkVictim("PersistTelemetry")
	if _, err := os.Stat(filepath.Join(tdir, TelemetryFile)); err != nil {
		t.Fatalf("telemetry.json missing: %v", err)
	}

	// Usage collector state: old fixed temp name statePath+".tmp".
	udir := t.TempDir()
	statePath := filepath.Join(udir, usageStateFileName)
	if err := os.Symlink(victim, statePath+".tmp"); err != nil {
		t.Fatal(err)
	}
	u := &usageCollector{
		statePath: statePath,
		state: usageCollectorState{
			Files:   map[string]usageFileMark{},
			Buckets: map[string]usageBucketVal{},
		},
	}
	u.saveState()
	checkVictim("usageCollector.saveState")
	if _, err := os.Stat(statePath); err != nil {
		t.Fatalf("usage state missing: %v", err)
	}
}
