package upgrade

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/thinkseek/spawn-node/proto"
)

// TestSwapCommitPointSurvivesSyncDirFailure verifies that once the rename
// installs the new binary, a directory fsync error is logged and the swap
// still succeeds: handleOffer must never persist a RolledBack marker while
// the new image is actually installed.
func TestSwapCommitPointSurvivesSyncDirFailure(t *testing.T) {
	dir, oldBytes := setupBinDir(t)
	newBytes := scriptBinary(shaNew)
	digest := digestOf(t, newBytes)
	blobPath := filepath.Join(t.TempDir(), "release-blob")
	writeFile(t, blobPath, newBytes, 0o600)

	prevSync := syncDirFn
	syncDirFn = func(string) error { return errors.New("injected fsync EIO") }
	t.Cleanup(func() { syncDirFn = prevSync })

	var logs []string
	drain := make(chan struct{}, 1)
	m := testManager(dir, shaOld, true, func(c *Config) {
		c.FetchBlob = func(context.Context, string) (string, error) { return blobPath, nil }
		c.Drain = func() { drain <- struct{}{} }
		c.Logf = func(format string, a ...any) {
			logs = append(logs, fmt.Sprintf(format, a...))
		}
	})
	offer := releaseOffer(7, shaNew, digest)
	m.handleOffer(context.Background(), offer)

	select {
	case <-drain:
	case <-time.After(3 * time.Second):
		t.Fatal("drain not requested after swap")
	}
	gotBin, err := os.ReadFile(filepath.Join(dir, BinFile))
	if err != nil || string(gotBin) != string(newBytes) {
		t.Fatalf("installed binary mismatch: err=%v", err)
	}
	gotPrev, err := os.ReadFile(filepath.Join(dir, PrevFile))
	if err != nil || string(gotPrev) != string(oldBytes) {
		t.Fatalf("prev binary mismatch: err=%v", err)
	}
	rec, err := ReadRecord(filepath.Join(dir, TrialFile))
	if err != nil {
		t.Fatalf("read trial record: %v", err)
	}
	if rec.RolledBack != "" || rec.To != shaNew || rec.Seq != 7 {
		t.Fatalf("trial record after committed swap = %+v, want pending seq=7 to=%s", rec, shaNew)
	}
	if rep := m.Report(); rep == nil || rep.State != proto.UpgradeStateUpgrading {
		t.Fatalf("report after committed swap = %+v, want upgrading", rep)
	}
	if !strings.Contains(strings.Join(logs, "\n"), "injected fsync EIO") {
		t.Fatalf("sync error was not logged: %v", logs)
	}
}
