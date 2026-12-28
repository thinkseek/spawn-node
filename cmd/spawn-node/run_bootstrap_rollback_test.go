package main

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"github.com/thinkseek/spawn-node/internal/upgrade"
	"github.com/thinkseek/spawn-node/proto"
)

// TestRunPostBootstrapFailureRollsBackTrialBuild verifies that a trial binary
// failing config load or post-config validation counts its start and rolls
// back through AfterRun instead of crash-looping forever.
func TestRunPostBootstrapFailureRollsBackTrialBuild(t *testing.T) {
	const sha = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	invalidCfg := filepath.Join(t.TempDir(), "invalid.json")
	if err := os.WriteFile(invalidCfg, []byte("{not-json"), 0o600); err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name string
		args func(root string) []string
	}{
		{
			name: "not enrolled",
			args: func(root string) []string {
				return []string{"run", "--gateway", "https://gw.example", "--root", root}
			},
		},
		{
			name: "invalid config",
			args: func(root string) []string {
				return []string{"run", "--gateway", "https://gw.example", "--root", root, "--config", invalidCfg}
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			binDir := t.TempDir()
			oldBin := []byte("#!/bin/sh\necho old\n")
			newBin := []byte("#!/bin/sh\necho regressed\n")
			if err := os.WriteFile(filepath.Join(binDir, upgrade.BinFile), newBin, 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(binDir, upgrade.PrevFile), oldBin, 0o755); err != nil {
				t.Fatal(err)
			}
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

			root := t.TempDir()
			var out, errb bytes.Buffer
			if code := run(tc.args(root), nil, &out, &errb); code != exitFailure {
				t.Fatalf("exit = %d, want %d (stderr=%q)", code, exitFailure, errb.String())
			}
			got, err := os.ReadFile(filepath.Join(binDir, upgrade.BinFile))
			if err != nil || !bytes.Equal(got, oldBin) {
				t.Fatalf("trial binary not rolled back: err=%v got=%q", err, got)
			}
			rec, err := upgrade.ReadRecord(trialPath)
			if err != nil {
				t.Fatal(err)
			}
			if rec.RolledBack != sha || rec.Reason != proto.UpgradeReasonCrashLoop {
				t.Fatalf("trial record = %+v, want RolledBack=%s reason=crash_loop", rec, sha)
			}
		})
	}
}
