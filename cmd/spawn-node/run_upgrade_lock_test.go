package main

import (
	"bytes"
	"path/filepath"
	"strings"
	"testing"

	"github.com/thinkseek/spawn-node/identity"
	"github.com/thinkseek/spawn-node/internal/upgrade"
)

// TestRunHelpInvalidFlagsAndLockedIdentityDoNotBurnTrialStarts verifies
// auto-upgrade trial starts are only counted for a real daemon start: help,
// bad flags, and a duplicate owner of the state lock all return before
// Bootstrap, and a locked identity maps to the documented exit code 76.
func TestRunHelpInvalidFlagsAndLockedIdentityDoNotBurnTrialStarts(t *testing.T) {
	const sha = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	binDir := t.TempDir()
	trialPath := filepath.Join(binDir, upgrade.TrialFile)
	if err := upgrade.WriteRecordAtomic(trialPath, &upgrade.Record{Seq: 7, To: sha, Starts: 0}); err != nil {
		t.Fatal(err)
	}
	prevHook := runUpgradeConfigHook
	t.Cleanup(func() { runUpgradeConfigHook = prevHook })
	runUpgradeConfigHook = func(c *upgrade.Config) {
		c.BinDir = binDir
		c.CurrentSHA = sha
		c.Enabled = true
		c.Logf = func(string, ...any) {}
	}
	checkStarts := func(want int) {
		t.Helper()
		rec, err := upgrade.ReadRecord(trialPath)
		if err != nil {
			t.Fatalf("read trial record: %v", err)
		}
		if rec.Starts != want {
			t.Fatalf("trial Starts = %d, want %d (trial record %+v)", rec.Starts, want, rec)
		}
	}

	root := t.TempDir()
	var out, errb bytes.Buffer
	if code := run([]string{"run", "--help", "--root", root}, nil, &out, &errb); code != exitOK {
		t.Fatalf("run --help exit = %d, want %d", code, exitOK)
	}
	checkStarts(0)

	out.Reset()
	errb.Reset()
	if code := run([]string{"run", "--not-a-flag", "--root", root}, nil, &out, &errb); code != exitUsage {
		t.Fatalf("run invalid flag exit = %d, want %d", code, exitUsage)
	}
	checkStarts(0)

	out.Reset()
	errb.Reset()
	if code := run([]string{"run", "--root", root}, nil, &out, &errb); code != exitUsage {
		t.Fatalf("run missing gateway exit = %d, want %d", code, exitUsage)
	}
	checkStarts(0)

	held, err := identity.Open(filepath.Join(root, "state"))
	if err != nil {
		t.Fatal(err)
	}
	defer held.Close()
	out.Reset()
	errb.Reset()
	if code := run([]string{"run", "--gateway", "https://gw.example", "--root", root}, nil, &out, &errb); code != exitIdentityLocked {
		t.Fatalf("run locked identity exit = %d, want %d (stderr=%q)", code, exitIdentityLocked, errb.String())
	}
	if exitIdentityLocked != 76 {
		t.Fatalf("exitIdentityLocked = %d, want 76", exitIdentityLocked)
	}
	if !strings.Contains(errb.String(), identity.ErrLocked.Error()) {
		t.Fatalf("locked run stderr lacks identity lock message: %q", errb.String())
	}
	checkStarts(0)

	// Sanity: a real start would count, proving the hook targets this trial.
	m := upgrade.New(upgrade.Config{BinDir: binDir, CurrentSHA: sha, Enabled: true, Logf: func(string, ...any) {}})
	if m.Bootstrap() != 0 {
		t.Fatal("Bootstrap returned non-zero")
	}
	checkStarts(1)
}
