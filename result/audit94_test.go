package result

import (
	"os"
	"path/filepath"
	"testing"
)

// Audit 94 P2-10: BuildLog removes both capture files and leaves only the
// final log in the result directory.
func TestBuildLogRemovesCapturesAudit94(t *testing.T) {
	dir := t.TempDir()
	lim := Limits{LogCap: 4096, HeadKeep: 256}
	co := capture(t, dir, "stdout", lim, []byte("out\n"))
	ce := capture(t, dir, "stderr", lim, []byte("err\n"))
	info, err := BuildLog(dir, co, ce, lim)
	if err != nil {
		t.Fatal(err)
	}
	if info.Bytes != int64(len("out\nerr\n")) {
		t.Fatalf("log bytes = %d", info.Bytes)
	}
	ents, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(ents) != 1 || ents[0].Name() != "log" {
		t.Fatalf("result dir after BuildLog = %v, want only [log]", ents)
	}
	if _, err := os.Stat(filepath.Join(dir, "log")); err != nil {
		t.Fatal(err)
	}
}
