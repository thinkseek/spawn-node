package mirror_test

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/thinkseek/spawn-node/cas"
	"github.com/thinkseek/spawn-node/internal/testrepo"
	"github.com/thinkseek/spawn-node/mirror"
)

// Audit 94 P2-7: a transient MakeReadOnly failure on an already promoted
// controller cache dir returns the error leaving the directory intact.
func TestPrepareControllerKeepsExistingDirOnFreezeFailureAudit94(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root can read mode-0000 directories")
	}
	files, err := testrepo.FixtureTree("../testdata/node-protocol-v1", "rsi/scenarios")
	if err != nil {
		t.Fatal(err)
	}
	pack := testrepo.Pack(files)
	store, _ := cas.Open(t.TempDir())
	d, err := store.PutBytes(cas.NSArtifacts, pack)
	if err != nil {
		t.Fatal(err)
	}
	cache := t.TempDir()
	dir := filepath.Join(cache, d.Hex)
	locked := filepath.Join(dir, "locked")
	if err := os.MkdirAll(locked, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(locked, 0o000); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(locked, 0o755) })
	if _, err := mirror.PrepareController(store.Path(d), d, cache, "rsi/scenarios", ""); err == nil {
		t.Fatal("PrepareController with unreadable existing dir succeeded")
	}
	if _, err := os.Lstat(dir); err != nil {
		t.Fatalf("existing controller dir deleted on freeze failure: %v", err)
	}
}
