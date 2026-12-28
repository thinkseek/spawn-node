package upgrade

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/thinkseek/spawn-node/proto"
)

func pendingTrial(t *testing.T) (string, []byte, []byte) {
	dir, oldBytes := setupBinDir(t)
	newBytes := scriptBinary(shaNew)
	writeFile(t, filepath.Join(dir, BinFile), newBytes, 0o755)
	writeFile(t, filepath.Join(dir, PrevFile), oldBytes, 0o755)
	if err := WriteRecordAtomic(filepath.Join(dir, TrialFile), &Record{Seq: 7, To: shaNew, Starts: 1}); err != nil {
		t.Fatal(err)
	}
	return dir, oldBytes, newBytes
}

func TestWatchNoBeatSerializedWithSignedBeat(t *testing.T) {
	dir, _, newBytes := pendingTrial(t)
	m := testManager(dir, shaNew, true, func(c *Config) { c.NoBeatTimeout = 20 * time.Millisecond })
	if m.Bootstrap() != 0 {
		t.Fatal("Bootstrap failed")
	}
	entered, release := make(chan struct{}), make(chan struct{})
	var once sync.Once
	m.testWatchTrial = func() { once.Do(func() { close(entered); <-release }) }
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go m.Run(ctx)
	<-entered
	m.OnSignedBeat()
	close(release)
	time.Sleep(100 * time.Millisecond)
	select {
	case <-m.ExitCh():
		t.Fatal("rollback after signed beat")
	default:
	}
	if got, _ := os.ReadFile(filepath.Join(dir, BinFile)); string(got) != string(newBytes) {
		t.Fatal("healthy build rolled back")
	}
	if _, err := os.Stat(filepath.Join(dir, TrialFile)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("trial not cleared: %v", err)
	}
	if m.Report() != nil {
		t.Fatal("report not cleared")
	}
}

func TestTrialTransitionsConcurrentConsistency(t *testing.T) {
	for i := 0; i < 12; i++ {
		dir, oldBytes, newBytes := pendingTrial(t)
		m := testManager(dir, shaNew, true, nil)
		if m.Bootstrap() != 0 {
			t.Fatal("bootstrap")
		}
		start := make(chan struct{})
		after := make(chan bool, 1)
		var wg sync.WaitGroup
		wg.Add(2)
		go func() { defer wg.Done(); <-start; m.OnSignedBeat() }()
		go func() { defer wg.Done(); <-start; _, h := m.AfterRun(1); after <- h }()
		close(start)
		wg.Wait()
		h := <-after
		bin, _ := os.ReadFile(filepath.Join(dir, BinFile))
		if string(bin) == string(newBytes) {
			if h {
				t.Fatalf("iter %d: confirmed rolled back", i)
			}
			continue
		}
		if string(bin) != string(oldBytes) || !h {
			t.Fatalf("iter %d: torn transition", i)
		}
		rec, err := ReadRecord(filepath.Join(dir, TrialFile))
		if err != nil || rec.RolledBack != shaNew || rec.Reason != proto.UpgradeReasonCrashLoop {
			t.Fatalf("iter %d: torn record %+v err=%v", i, rec, err)
		}
	}
}
