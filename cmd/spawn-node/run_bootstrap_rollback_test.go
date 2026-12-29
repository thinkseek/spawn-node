package main

import (
	"bytes"
	"crypto/ed25519"
	"os"
	"path/filepath"
	"testing"

	"github.com/thinkseek/spawn-node/identity"
	"github.com/thinkseek/spawn-node/internal/upgrade"
	"github.com/thinkseek/spawn-node/proto"
)

const rollbackTestSHA = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"

type trialFixture struct {
	binDir    string
	trialPath string
	oldBin    []byte
	newBin    []byte
}

func newTrialFixture(t *testing.T) trialFixture {
	t.Helper()
	f := trialFixture{
		binDir: t.TempDir(),
		oldBin: []byte("#!/bin/sh\necho old\n"),
		newBin: []byte("#!/bin/sh\necho regressed\n"),
	}
	if err := os.WriteFile(filepath.Join(f.binDir, upgrade.BinFile), f.newBin, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(f.binDir, upgrade.PrevFile), f.oldBin, 0o755); err != nil {
		t.Fatal(err)
	}
	f.trialPath = filepath.Join(f.binDir, upgrade.TrialFile)
	if err := upgrade.WriteRecordAtomic(f.trialPath, &upgrade.Record{Seq: 7, To: rollbackTestSHA, Starts: 0}); err != nil {
		t.Fatal(err)
	}
	prevHook := runUpgradeConfigHook
	t.Cleanup(func() { runUpgradeConfigHook = prevHook })
	runUpgradeConfigHook = func(c *upgrade.Config) {
		c.BinDir = f.binDir
		c.CurrentSHA = rollbackTestSHA
		c.Enabled = true
		c.Logf = func(string, ...any) {}
	}
	return f
}

func (f trialFixture) checkPendingIntact(t *testing.T) {
	t.Helper()
	rec, err := upgrade.ReadRecord(f.trialPath)
	if err != nil {
		t.Fatalf("read trial record: %v", err)
	}
	if rec.Starts != 0 || rec.RolledBack != "" || rec.To != rollbackTestSHA {
		t.Fatalf("trial record = %+v, want pending starts=0 to=%s", rec, rollbackTestSHA)
	}
	for name, want := range map[string][]byte{upgrade.BinFile: f.newBin, upgrade.PrevFile: f.oldBin} {
		got, err := os.ReadFile(filepath.Join(f.binDir, name))
		if err != nil || !bytes.Equal(got, want) {
			t.Fatalf("%s changed without rollback: err=%v got=%q", name, err, got)
		}
	}
}

func (f trialFixture) checkRolledBack(t *testing.T) {
	t.Helper()
	got, err := os.ReadFile(filepath.Join(f.binDir, upgrade.BinFile))
	if err != nil || !bytes.Equal(got, f.oldBin) {
		t.Fatalf("trial binary not rolled back: err=%v got=%q", err, got)
	}
	rec, err := upgrade.ReadRecord(f.trialPath)
	if err != nil {
		t.Fatal(err)
	}
	if rec.RolledBack != rollbackTestSHA || rec.Reason != proto.UpgradeReasonCrashLoop {
		t.Fatalf("trial record = %+v, want RolledBack=%s reason=crash_loop", rec, rollbackTestSHA)
	}
}

// enrolledRoot creates a state root holding a node key and pinned primary
// key, so the pre-bootstrap enrollment check passes.
func enrolledRoot(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	st, err := identity.Open(filepath.Join(root, "state"))
	if err != nil {
		t.Fatal(err)
	}
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		st.Close()
		t.Fatal(err)
	}
	if err := st.WriteKey(priv); err != nil {
		st.Close()
		t.Fatal(err)
	}
	if err := st.PinPrimary(pub); err != nil {
		st.Close()
		t.Fatal(err)
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	return root
}

// TestRunPostBootstrapFailureRollsBackTrialBuild verifies that a trial
// binary failing config load after Bootstrap counts its start and rolls
// back through AfterRun instead of crash-looping forever.
func TestRunPostBootstrapFailureRollsBackTrialBuild(t *testing.T) {
	missingCfg := filepath.Join(t.TempDir(), "invalid.json")
	if err := os.WriteFile(missingCfg, []byte("{not-json"), 0o600); err != nil {
		t.Fatal(err)
	}
	badFieldCfg := filepath.Join(t.TempDir(), "bad-field.json")
	if err := os.WriteFile(badFieldCfg, []byte(`{"drain_timeout":"not-a-duration"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name string
		cfg  string
	}{
		{name: "invalid config json", cfg: missingCfg},
		{name: "invalid config schema", cfg: badFieldCfg},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newTrialFixture(t)
			root := enrolledRoot(t)
			var out, errb bytes.Buffer
			if code := run([]string{"run", "--gateway", "https://gw.example", "--root", root, "--config", tc.cfg}, nil, &out, &errb); code != exitFailure {
				t.Fatalf("exit = %d, want %d (stderr=%q)", code, exitFailure, errb.String())
			}
			f.checkRolledBack(t)
		})
	}
}

// TestRunPreBootstrapCLIAndEnrollmentErrorsDoNotRollBackTrialBuild verifies
// that pure operator CLI/env validation and the enrollment check run before
// Bootstrap: a bad --gateway, bad --drain-timeout, or un-enrolled --root
// invocation leaves a live trial binary and its pending trial record
// untouched.
func TestRunPreBootstrapCLIAndEnrollmentErrorsDoNotRollBackTrialBuild(t *testing.T) {
	enrolled := enrolledRoot(t)
	cases := []struct {
		name string
		args func(freshRoot string) []string
		want int
	}{
		{
			name: "invalid gateway",
			args: func(string) []string {
				return []string{"run", "--gateway", "http://gw.example", "--root", enrolled}
			},
			want: exitFailure,
		},
		{
			name: "invalid drain timeout",
			args: func(string) []string {
				return []string{"run", "--gateway", "https://gw.example", "--root", enrolled, "--drain-timeout", "not-a-duration"}
			},
			want: exitUsage,
		},
		{
			name: "not enrolled",
			args: func(freshRoot string) []string {
				return []string{"run", "--gateway", "https://gw.example", "--root", freshRoot}
			},
			want: exitFailure,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newTrialFixture(t)
			var out, errb bytes.Buffer
			if code := run(tc.args(t.TempDir()), nil, &out, &errb); code != tc.want {
				t.Fatalf("exit = %d, want %d (stderr=%q)", code, tc.want, errb.String())
			}
			f.checkPendingIntact(t)
		})
	}
}
