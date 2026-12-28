package upgrade

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/thinkseek/spawn-node/proto"
)

const (
	shaNew  = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" // 40 lowercase hex
	shaOld  = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	shaHand = "cccccccccccccccccccccccccccccccccccccccc"
)

func digestOf(t *testing.T, b []byte) string {
	t.Helper()
	sum := sha256.Sum256(b)
	return proto.AssetDigestPrefix + hex.EncodeToString(sum[:])
}

func writeFile(t *testing.T, path string, content []byte, mode os.FileMode) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, content, mode); err != nil {
		t.Fatal(err)
	}
}

// setupBinDir creates a binary directory with a running old binary and
// returns its path and the old bytes.
func setupBinDir(t *testing.T) (string, []byte) {
	t.Helper()
	dir := t.TempDir()
	old := []byte("#!/bin/sh\necho old-spawn-node\n")
	writeFile(t, filepath.Join(dir, BinFile), old, 0o755)
	return dir, old
}

func releaseOffer(seq int64, sha, digest string) *proto.Release {
	return &proto.Release{
		Seq:      seq,
		Tag:      "v0.1.7",
		BuildSHA: sha,
		Assets:   map[string]string{"linux/amd64": digest},
	}
}

// scriptBinary is a tiny executable that behaves like the stamped
// `spawn-node version` probe: it prints spawn-node <version> <sha>.
func scriptBinary(sha string) []byte {
	return []byte("#!/bin/sh\necho \"spawn-node 0.1.7 " + sha + "\"\n")
}

func testManager(dir, curSHA string, enabled bool, cfg func(*Config)) *Manager {
	c := Config{
		BinDir:         dir,
		CurrentSHA:     curSHA,
		Platform:       "linux/amd64",
		Enabled:        enabled,
		Logf:           quietUpgradeLog,
		NoBeatTimeout:  200 * time.Millisecond,
		VersionTimeout: 5 * time.Second,
	}
	if cfg != nil {
		cfg(&c)
	}
	return New(c)
}

// quietUpgradeLog discards manager logs in unit tests (failures are asserted
// via state, not log output).
func quietUpgradeLog(string, ...any) {}

// TestGoodTrialFullFlow covers the happy path end to end with a real
// executable version probe: offer -> signed fetch bytes -> hash verify ->
// stage (0755) -> `version` check -> atomic swap + trial -> drain ->
// restart Bootstrap counts start 1 -> first signed beat clears the trial.
func TestGoodTrialFullFlow(t *testing.T) {
	dir, oldBytes := setupBinDir(t)
	newBytes := scriptBinary(shaNew)
	digest := digestOf(t, newBytes)
	blobPath := filepath.Join(t.TempDir(), "release-blob")
	writeFile(t, blobPath, newBytes, 0o600)

	var fetchCalls atomic.Int32
	drain := make(chan struct{}, 1)
	m := testManager(dir, shaOld, true, func(c *Config) {
		c.FetchBlob = func(ctx context.Context, d string) (string, error) {
			fetchCalls.Add(1)
			if d != digest {
				return "", fmt.Errorf("digest %q != %q", d, digest)
			}
			return blobPath, nil
		}
		c.Drain = func() { drain <- struct{}{} }
		// CheckVersion left nil: New wires the real exec probe.
	})

	offer := releaseOffer(7, shaNew, digest)
	if err := proto.ValidateRelease(offer); err != nil {
		t.Fatal(err)
	}
	m.handleOffer(context.Background(), offer)

	if fetchCalls.Load() != 1 {
		t.Fatalf("fetch calls = %d, want 1", fetchCalls.Load())
	}
	select {
	case <-drain:
	case <-time.After(2 * time.Second):
		t.Fatal("Drain was not requested after the swap")
	}

	// The new image is in place, executable, and the old one is preserved
	// as spawn-node.prev (hard link, same bytes).
	gotNew, err := os.ReadFile(filepath.Join(dir, BinFile))
	if err != nil {
		t.Fatal(err)
	}
	if string(gotNew) != string(newBytes) {
		t.Fatalf("installed binary bytes mismatch")
	}
	fi, err := os.Stat(filepath.Join(dir, BinFile))
	if err != nil {
		t.Fatal(err)
	}
	if perm := fi.Mode().Perm(); perm != 0o755 {
		t.Fatalf("installed binary mode = %o, want 0755", perm)
	}
	gotPrev, err := os.ReadFile(filepath.Join(dir, PrevFile))
	if err != nil {
		t.Fatal(err)
	}
	if string(gotPrev) != string(oldBytes) {
		t.Fatalf("prev bytes = %q, want old binary", gotPrev)
	}
	if _, err := os.Stat(filepath.Join(dir, NewFile)); !os.IsNotExist(err) {
		t.Fatalf("staging file .spawn-node.new should be renamed away, stat err=%v", err)
	}
	rec, err := ReadRecord(filepath.Join(dir, TrialFile))
	if err != nil {
		t.Fatal(err)
	}
	if rec.Seq != 7 || rec.To != shaNew || rec.Starts != 0 {
		t.Fatalf("pending trial = %+v, want seq7/to=%s/starts0", rec, shaNew)
	}
	rep := m.Report()
	if rep == nil || rep.State != proto.UpgradeStateUpgrading || rep.Seq != 7 || rep.BuildSHA != shaNew {
		t.Fatalf("report after swap = %+v", rep)
	}

	// The new image boots: Bootstrap counts its first start (0 -> 1) and
	// arms the trial; its first signed beat is the good end.
	m2 := testManager(dir, shaNew, true, nil)
	if code := m2.Bootstrap(); code != 0 {
		t.Fatalf("new-image Bootstrap code = %d, want 0", code)
	}
	rec2, err := ReadRecord(filepath.Join(dir, TrialFile))
	if err != nil {
		t.Fatal(err)
	}
	if rec2.Starts != 1 {
		t.Fatalf("starts after first boot = %d, want 1", rec2.Starts)
	}
	if r := m2.Report(); r == nil || r.State != proto.UpgradeStateUpgrading {
		t.Fatalf("new boot report = %+v", r)
	}
	m2.OnSignedBeat()
	if _, err := os.Stat(filepath.Join(dir, TrialFile)); !os.IsNotExist(err) {
		t.Fatalf("trial should be deleted after first signed beat, err=%v", err)
	}
	if r := m2.Report(); r != nil {
		t.Fatalf("report after confirmed beat = %+v, want nil", r)
	}
}

// TestOfferEnqueuesToWorker verifies OnOffer is non-blocking and Run
// performs the flow and invokes Drain.
func TestOfferEnqueuesToWorker(t *testing.T) {
	dir, _ := setupBinDir(t)
	newBytes := scriptBinary(shaNew)
	digest := digestOf(t, newBytes)
	blobPath := filepath.Join(t.TempDir(), "blob")
	writeFile(t, blobPath, newBytes, 0o600)
	drain := make(chan struct{}, 1)
	m := testManager(dir, shaOld, true, func(c *Config) {
		c.FetchBlob = func(context.Context, string) (string, error) { return blobPath, nil }
		c.Drain = func() { drain <- struct{}{} }
	})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go m.Run(ctx)
	m.OnOffer(releaseOffer(7, shaNew, digest))
	select {
	case <-drain:
	case <-time.After(3 * time.Second):
		t.Fatal("worker did not complete the offer and drain")
	}
}

// TestCrashLoopRollback covers the 4th-start rollback and the threshold.
func TestCrashLoopRollback(t *testing.T) {
	t.Run("fourth start rolls back", func(t *testing.T) {
		dir, oldBytes := setupBinDir(t)
		newBytes := scriptBinary(shaNew)
		writeFile(t, filepath.Join(dir, BinFile), newBytes, 0o755) // trial image is current
		writeFile(t, filepath.Join(dir, PrevFile), oldBytes, 0o755)
		if err := WriteRecordAtomic(filepath.Join(dir, TrialFile), &Record{
			Seq: 7, To: shaNew, Starts: MaxStarts - 1, // 3 -> this is the 4th start
		}); err != nil {
			t.Fatal(err)
		}
		var exited atomic.Int32
		m := testManager(dir, shaNew, true, func(c *Config) {
			c.OnExit = func(code int) { exited.Store(int32(code)) }
		})
		if code := m.Bootstrap(); code != 1 {
			t.Fatalf("Bootstrap code = %d, want 1", code)
		}
		if c, ok := m.ExitCode(); !ok || c != 1 {
			t.Fatalf("ExitCode = (%d,%v), want (1,true)", c, ok)
		}
		if exited.Load() != 1 {
			t.Fatalf("OnExit code = %d, want 1", exited.Load())
		}
		got, err := os.ReadFile(filepath.Join(dir, BinFile))
		if err != nil {
			t.Fatal(err)
		}
		if string(got) != string(oldBytes) {
			t.Fatal("spawn-node was not restored to the previous binary")
		}
		if _, err := os.Stat(filepath.Join(dir, PrevFile)); !os.IsNotExist(err) {
			t.Fatalf("spawn-node.prev should be consumed by the rename, err=%v", err)
		}
		rec, err := ReadRecord(filepath.Join(dir, TrialFile))
		if err != nil {
			t.Fatal(err)
		}
		if rec.RolledBack == "" || rec.RolledBack != shaNew || rec.Reason != proto.UpgradeReasonCrashLoop || rec.Seq != 7 {
			t.Fatalf("rolled record = %+v", rec)
		}
		r := m.Report()
		if r == nil || r.State != proto.UpgradeStateRolledBack || r.Reason != proto.UpgradeReasonCrashLoop {
			t.Fatalf("report = %+v", r)
		}

		// The restored old build boots, keeps the marker and refuses the
		// same seq offer (no re-fetch loop).
		var fetchCalls atomic.Int32
		m2 := testManager(dir, shaOld, true, func(c *Config) {
			c.FetchBlob = func(context.Context, string) (string, error) {
				fetchCalls.Add(1)
				return "", nil
			}
		})
		if code := m2.Bootstrap(); code != 0 {
			t.Fatalf("restored Bootstrap code = %d, want 0", code)
		}
		if r := m2.Report(); r == nil || r.State != proto.UpgradeStateRolledBack {
			t.Fatalf("restored report = %+v", r)
		}
		m2.OnOffer(releaseOffer(7, shaNew, digestOf(t, newBytes)))
		if fetchCalls.Load() != 0 {
			t.Fatalf("same seq re-offer triggered %d fetches; want 0", fetchCalls.Load())
		}
	})

	t.Run("third start does not roll back", func(t *testing.T) {
		dir, oldBytes := setupBinDir(t)
		newBytes := scriptBinary(shaNew)
		writeFile(t, filepath.Join(dir, BinFile), newBytes, 0o755)
		writeFile(t, filepath.Join(dir, PrevFile), oldBytes, 0o755)
		if err := WriteRecordAtomic(filepath.Join(dir, TrialFile), &Record{
			Seq: 7, To: shaNew, Starts: 2,
		}); err != nil {
			t.Fatal(err)
		}
		m := testManager(dir, shaNew, true, nil)
		if code := m.Bootstrap(); code != 0 {
			t.Fatalf("Bootstrap code = %d, want 0", code)
		}
		rec, _ := ReadRecord(filepath.Join(dir, TrialFile))
		if rec.Starts != 3 {
			t.Fatalf("starts = %d, want 3", rec.Starts)
		}
		got, _ := os.ReadFile(filepath.Join(dir, BinFile))
		if string(got) != string(newBytes) {
			t.Fatal("trial binary must remain in place before the 4th start")
		}
	})
}

// TestNoBeatRollback arms the 120s-class watchdog (shortened in tests) and
// rolls back with no_beat when no signed beat arrives.
func TestNoBeatRollback(t *testing.T) {
	dir, oldBytes := setupBinDir(t)
	newBytes := scriptBinary(shaNew)
	writeFile(t, filepath.Join(dir, BinFile), newBytes, 0o755)
	writeFile(t, filepath.Join(dir, PrevFile), oldBytes, 0o755)
	if err := WriteRecordAtomic(filepath.Join(dir, TrialFile), &Record{
		Seq: 7, To: shaNew, Starts: 1,
	}); err != nil {
		t.Fatal(err)
	}
	var onExit atomic.Int32
	m := testManager(dir, shaNew, true, func(c *Config) {
		c.NoBeatTimeout = 40 * time.Millisecond
		c.OnExit = func(code int) { onExit.Store(int32(code)) }
	})
	if code := m.Bootstrap(); code != 0 {
		t.Fatalf("Bootstrap = %d", code)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go m.Run(ctx)

	select {
	case <-m.ExitCh():
	case <-time.After(2 * time.Second):
		t.Fatal("no-beat watchdog did not request exit")
	}
	if c, ok := m.ExitCode(); !ok || c != 1 {
		t.Fatalf("ExitCode = (%d,%v)", c, ok)
	}
	if onExit.Load() != 1 {
		t.Fatalf("OnExit = %d, want 1", onExit.Load())
	}
	got, _ := os.ReadFile(filepath.Join(dir, BinFile))
	if string(got) != string(oldBytes) {
		t.Fatal("no_beat rollback did not restore the previous binary")
	}
	rec, _ := ReadRecord(filepath.Join(dir, TrialFile))
	if rec.Reason != proto.UpgradeReasonNoBeat || rec.RolledBack != shaNew {
		t.Fatalf("record = %+v, want no_beat rollback", rec)
	}
}

// TestBeatConfirmedDisarmsNoBeat shows a signed beat before the timeout
// clears the trial and prevents the rollback.
func TestBeatConfirmedDisarmsNoBeat(t *testing.T) {
	dir, _ := setupBinDir(t)
	newBytes := scriptBinary(shaNew)
	writeFile(t, filepath.Join(dir, BinFile), newBytes, 0o755)
	writeFile(t, filepath.Join(dir, PrevFile), oldBytesForTest(), 0o755)
	if err := WriteRecordAtomic(filepath.Join(dir, TrialFile), &Record{
		Seq: 7, To: shaNew, Starts: 1,
	}); err != nil {
		t.Fatal(err)
	}
	m := testManager(dir, shaNew, true, func(c *Config) { c.NoBeatTimeout = 120 * time.Millisecond })
	if code := m.Bootstrap(); code != 0 {
		t.Fatalf("Bootstrap = %d", code)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go m.Run(ctx)
	m.OnSignedBeat()
	time.Sleep(350 * time.Millisecond)
	select {
	case <-m.ExitCh():
		t.Fatal("watchdog rolled back despite a confirmed signed beat")
	default:
	}
	if _, err := os.Stat(filepath.Join(dir, TrialFile)); !os.IsNotExist(err) {
		t.Fatalf("trial should be cleared by the good beat, err=%v", err)
	}
}

func oldBytesForTest() []byte { return []byte("#!/bin/sh\necho old\n") }

// TestVerifyFailed covers a bad version probe and a digest mismatch; both
// must leave the running binary untouched and persist verify_failed.
func TestVerifyFailed(t *testing.T) {
	t.Run("version probe rejects wrong sha", func(t *testing.T) {
		dir, oldBytes := setupBinDir(t)
		digest := digestOf(t, scriptBinary(shaNew))
		blobPath := filepath.Join(t.TempDir(), "blob")
		writeFile(t, blobPath, scriptBinary(shaNew), 0o600)
		var versionCalls atomic.Int32
		m := testManager(dir, shaOld, true, func(c *Config) {
			c.FetchBlob = func(context.Context, string) (string, error) { return blobPath, nil }
			c.CheckVersion = func(ctx context.Context, p string) (string, error) {
				versionCalls.Add(1)
				return "spawn-node 0.1.7 deadbeef", nil // 8-hex but not the target
			}
		})
		m.handleOffer(context.Background(), releaseOffer(7, shaNew, digest))
		if versionCalls.Load() != 1 {
			t.Fatal("version probe not run once")
		}
		got, _ := os.ReadFile(filepath.Join(dir, BinFile))
		if string(got) != string(oldBytes) {
			t.Fatal("current binary changed after verify failure")
		}
		if _, err := os.Stat(filepath.Join(dir, NewFile)); !os.IsNotExist(err) {
			t.Fatal("staging file should be removed after failed version check")
		}
		rec, _ := ReadRecord(filepath.Join(dir, TrialFile))
		if rec.Reason != proto.UpgradeReasonVerifyFailed || rec.RolledBack != shaNew {
			t.Fatalf("record = %+v", rec)
		}
		if r := m.Report(); r == nil || r.State != proto.UpgradeStateRolledBack || r.Reason != proto.UpgradeReasonVerifyFailed {
			t.Fatalf("report = %+v", r)
		}
	})

	t.Run("version probe exits error", func(t *testing.T) {
		dir, oldBytes := setupBinDir(t)
		digest := digestOf(t, scriptBinary(shaNew))
		blobPath := filepath.Join(t.TempDir(), "blob")
		writeFile(t, blobPath, scriptBinary(shaNew), 0o600)
		m := testManager(dir, shaOld, true, func(c *Config) {
			c.FetchBlob = func(context.Context, string) (string, error) { return blobPath, nil }
			c.CheckVersion = func(context.Context, string) (string, error) {
				return "", errors.New("exit status 1")
			}
		})
		m.handleOffer(context.Background(), releaseOffer(7, shaNew, digest))
		got, _ := os.ReadFile(filepath.Join(dir, BinFile))
		if string(got) != string(oldBytes) {
			t.Fatal("binary changed after version-probe error")
		}
		rec, _ := ReadRecord(filepath.Join(dir, TrialFile))
		if rec.Reason != proto.UpgradeReasonVerifyFailed {
			t.Fatalf("reason = %q, want verify_failed", rec.Reason)
		}
	})

	t.Run("digest mismatch", func(t *testing.T) {
		dir, oldBytes := setupBinDir(t)
		// Offer names the digest of the expected bytes, but the fetcher
		// returns different bytes.
		digest := digestOf(t, scriptBinary(shaNew))
		blobPath := filepath.Join(t.TempDir(), "blob")
		writeFile(t, blobPath, []byte("totally different bytes"), 0o600)
		m := testManager(dir, shaOld, true, func(c *Config) {
			c.FetchBlob = func(context.Context, string) (string, error) { return blobPath, nil }
		})
		m.handleOffer(context.Background(), releaseOffer(7, shaNew, digest))
		got, _ := os.ReadFile(filepath.Join(dir, BinFile))
		if string(got) != string(oldBytes) {
			t.Fatal("binary changed after digest mismatch")
		}
		rec, _ := ReadRecord(filepath.Join(dir, TrialFile))
		if rec.Reason != proto.UpgradeReasonVerifyFailed {
			t.Fatalf("reason = %q, want verify_failed", rec.Reason)
		}
	})
}

// TestFetchFailed records fetch_failed and does not touch the binary.
func TestFetchFailed(t *testing.T) {
	dir, oldBytes := setupBinDir(t)
	digest := digestOf(t, scriptBinary(shaNew))
	m := testManager(dir, shaOld, true, func(c *Config) {
		c.FetchBlob = func(context.Context, string) (string, error) {
			return "", errors.New("gateway 502")
		}
	})
	m.handleOffer(context.Background(), releaseOffer(7, shaNew, digest))
	got, _ := os.ReadFile(filepath.Join(dir, BinFile))
	if string(got) != string(oldBytes) {
		t.Fatal("binary changed after fetch failure")
	}
	rec, _ := ReadRecord(filepath.Join(dir, TrialFile))
	if rec.Reason != proto.UpgradeReasonFetchFailed {
		t.Fatalf("reason = %q, want fetch_failed", rec.Reason)
	}
	if r := m.Report(); r == nil || r.Reason != proto.UpgradeReasonFetchFailed {
		t.Fatalf("report = %+v", r)
	}
}

// TestHandInstallOverride deletes a pending trial that names a build other
// than the one running.
func TestHandInstallOverride(t *testing.T) {
	dir, _ := setupBinDir(t)
	if err := WriteRecordAtomic(filepath.Join(dir, TrialFile), &Record{
		Seq: 7, To: shaNew, Starts: 2,
	}); err != nil {
		t.Fatal(err)
	}
	m := testManager(dir, shaHand, true, nil) // running build is a hand-installed different SHA
	if code := m.Bootstrap(); code != 0 {
		t.Fatalf("Bootstrap = %d, want 0", code)
	}
	if _, err := os.Stat(filepath.Join(dir, TrialFile)); !os.IsNotExist(err) {
		t.Fatalf("hand-install trial should be deleted, err=%v", err)
	}
	if r := m.Report(); r != nil {
		t.Fatalf("report = %+v, want nil after hand-install override", r)
	}
}

// TestKillSwitchOff covers the node-side switch and the env resolver.
func TestKillSwitchOff(t *testing.T) {
	cases := []struct {
		name         string
		env          string
		invocationID string
		want         bool
	}{
		{"no override under systemd", "", "inv-1", true},
		{"no override hand run", "", "", false},
		{"off under systemd", "off", "inv-1", false},
		{"0", "0", "inv-1", false},
		{"false", "false", "inv-1", false},
		{"no", "no", "inv-1", false},
		{"disabled", "disabled", "inv-1", false},
		{"on forces even hand run", "on", "", true},
		{"true forces", "true", "", true},
		{"yes forces", "yes", "", true},
		{"enabled forces", "enabled", "", true},
		{"whitespace off", "  OFF ", "inv-1", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			getenv := func(k string) string {
				if k == "SPAWN_NODE_AUTO_UPGRADE" {
					return tc.env
				}
				return ""
			}
			if got := AutoEnabled(getenv, tc.invocationID); got != tc.want {
				t.Fatalf("AutoEnabled = %v, want %v", got, tc.want)
			}
		})
	}

	dir, _ := setupBinDir(t)
	digest := digestOf(t, scriptBinary(shaNew))
	var fetchCalls atomic.Int32
	m := testManager(dir, shaOld, false, func(c *Config) { // Enabled=false
		c.FetchBlob = func(context.Context, string) (string, error) {
			fetchCalls.Add(1)
			return "", nil
		}
	})
	m.OnOffer(releaseOffer(7, shaNew, digest))
	if fetchCalls.Load() != 0 {
		t.Fatal("disabled manager fetched despite kill switch")
	}
	if r := m.Report(); r != nil {
		t.Fatalf("disabled manager reported %+v", r)
	}
}

// TestAfterRunPreBeatExit covers the top-level exit rollback and the 76/78
// preservation.
func TestAfterRunPreBeatExit(t *testing.T) {
	t.Run("non-zero pre-beat exit rolls back", func(t *testing.T) {
		dir, oldBytes := setupBinDir(t)
		newBytes := scriptBinary(shaNew)
		writeFile(t, filepath.Join(dir, BinFile), newBytes, 0o755)
		writeFile(t, filepath.Join(dir, PrevFile), oldBytes, 0o755)
		if err := WriteRecordAtomic(filepath.Join(dir, TrialFile), &Record{
			Seq: 7, To: shaNew, Starts: 1,
		}); err != nil {
			t.Fatal(err)
		}
		m := testManager(dir, shaNew, true, nil)
		if code := m.Bootstrap(); code != 0 {
			t.Fatalf("Bootstrap = %d", code)
		}
		rc, handled := m.AfterRun(1)
		if !handled || rc != 1 {
			t.Fatalf("AfterRun(1) = (%d,%v), want (1,true)", rc, handled)
		}
		got, _ := os.ReadFile(filepath.Join(dir, BinFile))
		if string(got) != string(oldBytes) {
			t.Fatal("pre-beat exit did not roll back")
		}
		rec, _ := ReadRecord(filepath.Join(dir, TrialFile))
		if rec.Reason != proto.UpgradeReasonCrashLoop {
			t.Fatalf("reason = %q, want crash_loop", rec.Reason)
		}
	})

	for _, code := range []int{76, 78} {
		t.Run(fmt.Sprintf("preserve exit %d", code), func(t *testing.T) {
			dir, oldBytes := setupBinDir(t)
			newBytes := scriptBinary(shaNew)
			writeFile(t, filepath.Join(dir, BinFile), newBytes, 0o755)
			writeFile(t, filepath.Join(dir, PrevFile), oldBytes, 0o755)
			if err := WriteRecordAtomic(filepath.Join(dir, TrialFile), &Record{
				Seq: 7, To: shaNew, Starts: 1,
			}); err != nil {
				t.Fatal(err)
			}
			m := testManager(dir, shaNew, true, nil)
			if c := m.Bootstrap(); c != 0 {
				t.Fatalf("Bootstrap = %d", c)
			}
			rc, handled := m.AfterRun(code)
			if handled || rc != code {
				t.Fatalf("AfterRun(%d) = (%d,%v), want (%d,false)", code, rc, handled, code)
			}
			got, _ := os.ReadFile(filepath.Join(dir, BinFile))
			if string(got) != string(newBytes) {
				t.Fatalf("exit %d must not trigger rollback", code)
			}
			rec, _ := ReadRecord(filepath.Join(dir, TrialFile))
			if rec.RolledBack != "" {
				t.Fatalf("exit %d must leave the pending trial intact", code)
			}
		})
	}

	t.Run("clean exit does not roll back", func(t *testing.T) {
		dir, _ := setupBinDir(t)
		if err := WriteRecordAtomic(filepath.Join(dir, TrialFile), &Record{
			Seq: 7, To: shaNew, Starts: 1,
		}); err != nil {
			t.Fatal(err)
		}
		m := testManager(dir, shaNew, true, nil)
		_ = m.Bootstrap()
		if rc, handled := m.AfterRun(0); handled || rc != 0 {
			t.Fatalf("AfterRun(0) = (%d,%v)", rc, handled)
		}
	})

	t.Run("steady process exit is untouched", func(t *testing.T) {
		dir, _ := setupBinDir(t)
		m := testManager(dir, shaOld, true, nil)
		if rc, handled := m.AfterRun(1); handled || rc != 1 {
			t.Fatalf("AfterRun(1) on steady manager = (%d,%v)", rc, handled)
		}
	})

	t.Run("no-beat exit code already requested", func(t *testing.T) {
		dir, _ := setupBinDir(t)
		m := testManager(dir, shaOld, true, nil)
		m.exitCode.Store(1)
		m.exitDone.Store(true)
		rc, handled := m.AfterRun(1)
		if !handled || rc != 1 {
			t.Fatalf("AfterRun = (%d,%v), want (1,true)", rc, handled)
		}
	})
}

func TestVersionMatches(t *testing.T) {
	cases := []struct {
		line string
		sha  string
		want bool
	}{
		{fmt.Sprintf("spawn-node 0.1.7 %s", shaNew), shaNew, true},
		{fmt.Sprintf("spawn-node 0.1.7 %s", shaNew[:7]), shaNew, true}, // printed prefix
		{"spawn-node 0.1.7 deadbeef", shaNew, false},
		{"spawn-node 0.1.7", shaNew, false}, // no commit token
		{"other 0.1.7 " + shaNew, shaNew, false},
		{"", shaNew, false},
	}
	for _, c := range cases {
		if got := versionMatches(c.line, c.sha); got != c.want {
			t.Errorf("versionMatches(%q,%s)=%v want %v", c.line, c.sha, got, c.want)
		}
	}
}

func TestTrialRecordAtomicRoundTrip(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, TrialFile)
	rec := &Record{Seq: 123, To: shaNew, Starts: 2}
	if err := WriteRecordAtomic(path, rec); err != nil {
		t.Fatal(err)
	}
	got, err := ReadRecord(path)
	if err != nil {
		t.Fatal(err)
	}
	if *got != *rec {
		t.Fatalf("round trip = %+v want %+v", got, rec)
	}
	// The temp file must not linger.
	entries, _ := os.ReadDir(dir)
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".spawn-node-trial-") {
			t.Fatalf("temp trial file left behind: %s", e.Name())
		}
	}
}

// TestRollbackRejectsOlderSeqOffer verifies that a persisted rolled-back marker
// at seq N blocks any offer with seq <= N (not just seq == N), preserving the
// rollback breaker until a strictly newer seq > N arrives.
func TestRollbackRejectsOlderSeqOffer(t *testing.T) {
	dir, oldBytes := setupBinDir(t)
	if err := WriteRecordAtomic(filepath.Join(dir, TrialFile), &Record{
		Seq: 7, RolledBack: shaNew, Reason: proto.UpgradeReasonCrashLoop,
	}); err != nil {
		t.Fatal(err)
	}

	handBytes := scriptBinary(shaHand)
	handDigest := digestOf(t, handBytes)
	handBlob := filepath.Join(t.TempDir(), "hand-blob")
	writeFile(t, handBlob, handBytes, 0o600)

	var fetchCalls atomic.Int32
	drain := make(chan struct{}, 2)
	m := testManager(dir, shaOld, true, func(c *Config) {
		c.FetchBlob = func(context.Context, string) (string, error) {
			fetchCalls.Add(1)
			return handBlob, nil
		}
		c.Drain = func() { drain <- struct{}{} }
	})
	if code := m.Bootstrap(); code != 0 {
		t.Fatalf("Bootstrap = %d, want 0", code)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go m.Run(ctx)

	// Older seq offers (seq < 7) and equal seq (seq == 7) must all be rejected
	// without fetching, swapping, or overwriting the seq 7 rollback breaker.
	for _, seq := range []int64{1, 6, 7} {
		m.OnOffer(releaseOffer(seq, shaHand, handDigest))
	}
	time.Sleep(50 * time.Millisecond)

	if got := fetchCalls.Load(); got != 0 {
		t.Fatalf("older/equal seq offers triggered %d fetches, want 0", got)
	}
	rep := m.Report()
	if rep == nil || rep.State != proto.UpgradeStateRolledBack || rep.Seq != 7 ||
		rep.BuildSHA != shaNew || rep.Reason != proto.UpgradeReasonCrashLoop {
		t.Fatalf("rollback report overwritten: got %+v, want seq=7 rolled_back", rep)
	}
	rec, err := ReadRecord(filepath.Join(dir, TrialFile))
	if err != nil {
		t.Fatal(err)
	}
	if rec.Seq != 7 || rec.RolledBack != shaNew || rec.Reason != proto.UpgradeReasonCrashLoop {
		t.Fatalf("trial rollback marker overwritten: got %+v", rec)
	}
	if bin, _ := os.ReadFile(filepath.Join(dir, BinFile)); string(bin) != string(oldBytes) {
		t.Fatalf("running binary modified by older seq offer")
	}

	// Strictly newer seq (8 > 7) must still be accepted.
	m.OnOffer(releaseOffer(8, shaHand, handDigest))
	select {
	case <-drain:
	case <-time.After(3 * time.Second):
		t.Fatal("strictly newer seq 8 offer was not accepted after seq 7 rollback")
	}
	if got := fetchCalls.Load(); got != 1 {
		t.Fatalf("fetch calls after seq 8 = %d, want 1", got)
	}
}

// TestSwapKeepsBusyDuringAsyncDrainPreservingPrev verifies that once Swap
// succeeds and triggers an asynchronous Drain, m.busy stays held so a second
// offer arriving before process exit cannot run Swap again and overwrite
// spawn-node.prev with the unverified first image.
func TestSwapKeepsBusyDuringAsyncDrainPreservingPrev(t *testing.T) {
	dir, oldBytes := setupBinDir(t)
	bytes1 := scriptBinary(shaNew)
	digest1 := digestOf(t, bytes1)
	blob1 := filepath.Join(t.TempDir(), "blob-1")
	writeFile(t, blob1, bytes1, 0o600)

	bytes2 := scriptBinary(shaHand)
	digest2 := digestOf(t, bytes2)
	blob2 := filepath.Join(t.TempDir(), "blob-2")
	writeFile(t, blob2, bytes2, 0o600)

	var fetchCalls atomic.Int32
	drain := make(chan struct{}, 4)
	m := testManager(dir, shaOld, true, func(c *Config) {
		c.FetchBlob = func(_ context.Context, d string) (string, error) {
			fetchCalls.Add(1)
			if d == digest1 {
				return blob1, nil
			}
			return blob2, nil
		}
		// Async drain: returns immediately while daemon drains in background.
		c.Drain = func() { drain <- struct{}{} }
	})

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go m.Run(ctx)

	m.OnOffer(releaseOffer(7, shaNew, digest1))
	select {
	case <-drain:
	case <-time.After(3 * time.Second):
		t.Fatal("first offer did not complete swap and request drain")
	}

	// Second offer arrives while asynchronous drain is still in progress.
	m.OnOffer(releaseOffer(8, shaHand, digest2))
	time.Sleep(100 * time.Millisecond)

	if got := fetchCalls.Load(); got != 1 {
		t.Fatalf("second offer during post-swap drain triggered fetch (calls=%d, want 1)", got)
	}
	gotPrev, err := os.ReadFile(filepath.Join(dir, PrevFile))
	if err != nil {
		t.Fatal(err)
	}
	if string(gotPrev) != string(oldBytes) {
		t.Fatalf("spawn-node.prev overwritten during async drain: rollback point lost")
	}
	gotBin, err := os.ReadFile(filepath.Join(dir, BinFile))
	if err != nil {
		t.Fatal(err)
	}
	if string(gotBin) != string(bytes1) {
		t.Fatalf("spawn-node binary unexpectedly replaced by second offer")
	}
	rec, err := ReadRecord(filepath.Join(dir, TrialFile))
	if err != nil {
		t.Fatal(err)
	}
	if rec.Seq != 7 || rec.To != shaNew {
		t.Fatalf("trial record = %+v, want seq=7 to=%s", rec, shaNew)
	}

	// Counterpart: a pre-swap failure must release m.busy so a strictly newer
	// seq can still proceed.
	dir2, _ := setupBinDir(t)
	var failFirst atomic.Bool
	failFirst.Store(true)
	drain2 := make(chan struct{}, 2)
	m2 := testManager(dir2, shaOld, true, func(c *Config) {
		c.FetchBlob = func(_ context.Context, _ string) (string, error) {
			if failFirst.CompareAndSwap(true, false) {
				return "", errors.New("transient 502")
			}
			return blob2, nil
		}
		c.Drain = func() { drain2 <- struct{}{} }
	})
	ctx2, cancel2 := context.WithCancel(context.Background())
	defer cancel2()
	go m2.Run(ctx2)
	m2.OnOffer(releaseOffer(7, shaNew, digest1))
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if r := m2.Report(); r != nil && r.State == proto.UpgradeStateRolledBack && r.Seq == 7 {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	m2.OnOffer(releaseOffer(8, shaHand, digest2))
	select {
	case <-drain2:
	case <-time.After(3 * time.Second):
		t.Fatal("pre-swap failure did not release busy for strictly newer seq 8")
	}
}

// TestContextCancelDoesNotBlacklistSeq verifies that cancelling the run
// context during FetchBlob or CheckVersion (e.g. handover, OnExit, or SIGTERM)
// releases busy without persisting a RolledBack marker or reporting rollback,
// so a subsequent delivery of the same seq can upgrade normally.
func TestContextCancelDoesNotBlacklistSeq(t *testing.T) {
	t.Run("cancel during FetchBlob allows same seq retry", func(t *testing.T) {
		dir, oldBytes := setupBinDir(t)
		newBytes := scriptBinary(shaNew)
		digest := digestOf(t, newBytes)
		blobPath := filepath.Join(t.TempDir(), "blob")
		writeFile(t, blobPath, newBytes, 0o600)

		fetchStarted := make(chan struct{})
		var blockFetch atomic.Bool
		blockFetch.Store(true)
		drain := make(chan struct{}, 2)

		m := testManager(dir, shaOld, true, func(c *Config) {
			c.FetchBlob = func(ctx context.Context, _ string) (string, error) {
				if blockFetch.CompareAndSwap(true, false) {
					close(fetchStarted)
					<-ctx.Done()
					return "", ctx.Err()
				}
				return blobPath, nil
			}
			c.Drain = func() { drain <- struct{}{} }
		})

		ctx1, cancel1 := context.WithCancel(context.Background())
		run1Done := make(chan struct{})
		go func() {
			defer close(run1Done)
			m.Run(ctx1)
		}()

		m.OnOffer(releaseOffer(7, shaNew, digest))
		select {
		case <-fetchStarted:
		case <-time.After(2 * time.Second):
			t.Fatal("FetchBlob did not start")
		}
		cancel1()
		select {
		case <-run1Done:
		case <-time.After(2 * time.Second):
			t.Fatal("Run did not exit after cancel")
		}

		if _, err := os.Stat(filepath.Join(dir, TrialFile)); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("cancelled fetch must not persist trial/rollback file, stat err=%v", err)
		}
		if r := m.Report(); r != nil {
			t.Fatalf("cancelled fetch must clear upgrading/rollback report, got %+v", r)
		}
		if got, _ := os.ReadFile(filepath.Join(dir, BinFile)); string(got) != string(oldBytes) {
			t.Fatal("binary modified on cancelled fetch")
		}

		// Re-receiving the exact same seq=7 after cancellation must succeed.
		ctx2, cancel2 := context.WithCancel(context.Background())
		defer cancel2()
		go m.Run(ctx2)
		m.OnOffer(releaseOffer(7, shaNew, digest))
		select {
		case <-drain:
		case <-time.After(3 * time.Second):
			t.Fatal("same seq 7 offer did not succeed after prior fetch cancellation")
		}
		rec, err := ReadRecord(filepath.Join(dir, TrialFile))
		if err != nil || rec.Seq != 7 || rec.To != shaNew || rec.RolledBack != "" {
			t.Fatalf("trial record after retry = %+v err=%v", rec, err)
		}
	})

	t.Run("cancel during CheckVersion cleans staged file and allows same seq retry", func(t *testing.T) {
		dir, oldBytes := setupBinDir(t)
		newBytes := scriptBinary(shaNew)
		digest := digestOf(t, newBytes)
		blobPath := filepath.Join(t.TempDir(), "blob")
		writeFile(t, blobPath, newBytes, 0o600)

		probeStarted := make(chan struct{})
		var blockProbe atomic.Bool
		blockProbe.Store(true)
		drain := make(chan struct{}, 2)

		m := testManager(dir, shaOld, true, func(c *Config) {
			c.FetchBlob = func(context.Context, string) (string, error) { return blobPath, nil }
			c.CheckVersion = func(ctx context.Context, _ string) (string, error) {
				if blockProbe.CompareAndSwap(true, false) {
					close(probeStarted)
					<-ctx.Done()
					return "", ctx.Err()
				}
				return "spawn-node 0.1.7 " + shaNew, nil
			}
			c.Drain = func() { drain <- struct{}{} }
		})

		ctx1, cancel1 := context.WithCancel(context.Background())
		run1Done := make(chan struct{})
		go func() {
			defer close(run1Done)
			m.Run(ctx1)
		}()

		m.OnOffer(releaseOffer(7, shaNew, digest))
		select {
		case <-probeStarted:
		case <-time.After(2 * time.Second):
			t.Fatal("CheckVersion did not start")
		}
		cancel1()
		select {
		case <-run1Done:
		case <-time.After(2 * time.Second):
			t.Fatal("Run did not exit after cancel")
		}

		if _, err := os.Stat(filepath.Join(dir, TrialFile)); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("cancelled version probe must not persist trial/rollback file, stat err=%v", err)
		}
		if _, err := os.Stat(filepath.Join(dir, NewFile)); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("staged binary must be cleaned up on cancel, stat err=%v", err)
		}
		if r := m.Report(); r != nil {
			t.Fatalf("cancelled version probe must not report rollback/upgrading, got %+v", r)
		}
		if got, _ := os.ReadFile(filepath.Join(dir, BinFile)); string(got) != string(oldBytes) {
			t.Fatal("binary modified on cancelled version probe")
		}

		// Re-receiving the exact same seq=7 must succeed.
		ctx2, cancel2 := context.WithCancel(context.Background())
		defer cancel2()
		go m.Run(ctx2)
		m.OnOffer(releaseOffer(7, shaNew, digest))
		select {
		case <-drain:
		case <-time.After(3 * time.Second):
			t.Fatal("same seq 7 offer did not succeed after prior CheckVersion cancellation")
		}
	})

	t.Run("CheckVersion timeout with live parent ctx still records verify_failed", func(t *testing.T) {
		dir, _ := setupBinDir(t)
		newBytes := scriptBinary(shaNew)
		digest := digestOf(t, newBytes)
		blobPath := filepath.Join(t.TempDir(), "blob")
		writeFile(t, blobPath, newBytes, 0o600)

		m := testManager(dir, shaOld, true, func(c *Config) {
			c.VersionTimeout = 20 * time.Millisecond
			c.FetchBlob = func(context.Context, string) (string, error) { return blobPath, nil }
			c.CheckVersion = func(ctx context.Context, _ string) (string, error) {
				<-ctx.Done()
				return "", ctx.Err()
			}
		})
		m.handleOffer(context.Background(), releaseOffer(7, shaNew, digest))
		rec, err := ReadRecord(filepath.Join(dir, TrialFile))
		if err != nil || rec.RolledBack != shaNew || rec.Reason != proto.UpgradeReasonVerifyFailed {
			t.Fatalf("hung staged binary must still record verify_failed, got rec=%+v err=%v", rec, err)
		}
	})
}
