package result

import (
	"os"
	"path/filepath"
	"testing"
)

func TestResultAtomicWritersDoNotFollowPreplantedSymlinks(t *testing.T) {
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

	// WriteMeta: old fixed temp name meta.json.part.
	mdir := t.TempDir()
	if err := os.Symlink(victim, filepath.Join(mdir, MetaFile+".part")); err != nil {
		t.Fatal(err)
	}
	line := []byte(`{"v":1}` + "\n")
	if err := WriteMeta(mdir, line); err != nil {
		t.Fatalf("WriteMeta: %v", err)
	}
	checkVictim("WriteMeta")
	if b, err := os.ReadFile(filepath.Join(mdir, MetaFile)); err != nil || string(b) != string(line) {
		t.Fatalf("meta.json = %q (%v)", b, err)
	}

	// WriteTelemetry: old fixed temp name .telemetry.tmp.
	tdir := t.TempDir()
	if err := os.Symlink(victim, filepath.Join(tdir, ".telemetry.tmp")); err != nil {
		t.Fatal(err)
	}
	want := Telemetry{WallMs: 42}
	if err := WriteTelemetry(tdir, want); err != nil {
		t.Fatalf("WriteTelemetry: %v", err)
	}
	checkVictim("WriteTelemetry")
	if got, err := ReadTelemetry(tdir); err != nil || got != want {
		t.Fatalf("telemetry = %+v (%v)", got, err)
	}

	// BuildLog: old fixed temp name log.part.
	ldir := t.TempDir()
	if err := os.Symlink(victim, filepath.Join(ldir, "log.part")); err != nil {
		t.Fatal(err)
	}
	lim := Limits{LogCap: 4096, HeadKeep: 256}
	co := capture(t, ldir, "stdout", lim, []byte("out\n"))
	ce := capture(t, ldir, "stderr", lim, []byte("err\n"))
	if _, err := BuildLog(ldir, co, ce, lim); err != nil {
		t.Fatalf("BuildLog: %v", err)
	}
	checkVictim("BuildLog")
	if b, err := os.ReadFile(filepath.Join(ldir, "log")); err != nil || string(b) != "out\nerr\n" {
		t.Fatalf("log = %q (%v)", b, err)
	}
}
