package agentexec

import (
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/thinkseek/spawn-node/proto"
	"github.com/thinkseek/spawn-node/tiers"
)

func askL1() tiers.Ask { return tiers.Ask{Tier: tiers.L1} }

// TestWrapSnapshotDirRunsEngineInMaterializedWorkspace proves PR-C2 finding
// #3: when agent-wrap is given --snapshot-dir (the materialized
// snapshot_digest tree), the engine's working directory IS that directory
// (never the ignored clone path), the git clone/checkout is skipped, and a
// minimal outcome handoff is written.
func TestWrapSnapshotDirRunsEngineInMaterializedWorkspace(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("snapshot wrap cwd assertion uses the shell engine script")
	}
	root := t.TempDir()
	snapDir := filepath.Join(root, "job.1", "snapshot")
	if err := os.MkdirAll(snapDir, 0o700); err != nil {
		t.Fatal(err)
	}
	// The materialized tree carries the agent's work marker.
	if err := os.WriteFile(filepath.Join(snapDir, "work.txt"), []byte("restored work"), 0o600); err != nil {
		t.Fatal(err)
	}
	scratch := filepath.Join(root, "job.1", "l1")
	out := filepath.Join(root, "job.1", "out")
	if err := os.MkdirAll(out, 0o700); err != nil {
		t.Fatal(err)
	}
	cwdFile := filepath.Join(root, "engine-cwd.txt")
	// A fake engine: record its PWD (runEngine sets cmd.Dir to the ws).
	engine := filepath.Join(root, "fake-engine.sh")
	script := "#!/bin/sh\nprintf '%s\\n' \"$PWD\" > \"$1\"\n"
	if err := os.WriteFile(engine, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}

	code := Wrap(WrapOptions{
		Dir:         scratch,
		Out:         out,
		SnapshotDir: snapDir,
		Engine:      []string{engine, cwdFile},
		Stdin:       strings.NewReader(""),
		Stdout:      io.Discard,
		Stderr:      io.Discard,
	})
	if code != 0 {
		t.Fatalf("Wrap snapshot code = %d, want 0", code)
	}
	gotCWD, err := os.ReadFile(cwdFile)
	if err != nil {
		t.Fatalf("engine did not record its cwd: %v", err)
	}
	if strings.TrimSpace(string(gotCWD)) != snapDir {
		t.Fatalf("engine cwd = %q, want materialized snapshot dir %q", strings.TrimSpace(string(gotCWD)), snapDir)
	}
	// The snapshot tree was not replaced by a clone: its marker survives.
	if b, err := os.ReadFile(filepath.Join(snapDir, "work.txt")); err != nil || string(b) != "restored work" {
		t.Fatalf("snapshot marker missing/changed: %q err=%v", b, err)
	}
	// Minimal snapshot handoff carries the engine exit and the empty-base
	// marker (Head=="") the executor reader accepts as no git return.
	hb, err := os.ReadFile(filepath.Join(out, HandoffFile))
	if err != nil {
		t.Fatalf("handoff not written: %v", err)
	}
	var h Handoff
	if err := json.Unmarshal(hb, &h); err != nil {
		t.Fatal(err)
	}
	if h.EngineExit == nil || *h.EngineExit != 0 || h.EngineSignal != nil {
		t.Fatalf("snapshot handoff outcome = %+v", h)
	}
	if h.Head != "" || h.Base != "" || h.BundleSHA256 != proto.EmptySHA256Hex {
		t.Fatalf("snapshot handoff identity = %+v", h)
	}
}

// TestParseWrapArgsSnapshotMode relaxes mirror/base and parses the flag.
func TestParseWrapArgsSnapshotMode(t *testing.T) {
	root := t.TempDir()
	snap := filepath.Join(root, "snapshot")
	scratch := filepath.Join(root, "l1")
	out := filepath.Join(root, "out")
	o, err := ParseWrapArgs([]string{
		"--dir", scratch, "--out", out, "--snapshot-dir", snap,
		"--", "/bin/true",
	})
	if err != nil {
		t.Fatal(err)
	}
	if o.SnapshotDir != snap || o.Mirror != "" || o.Base != "" || len(o.Engine) != 1 {
		t.Fatalf("parsed options = %+v", o)
	}
	// A relative snapshot dir is refused.
	if _, err := ParseWrapArgs([]string{"--dir", scratch, "--out", out, "--snapshot-dir", "relative/snap", "--", "/bin/true"}); err == nil {
		t.Fatal("relative --snapshot-dir must be rejected")
	}
	// Normal git mode still requires mirror + 40-hex base.
	if _, err := ParseWrapArgs([]string{"--dir", scratch, "--out", out, "--", "/bin/true"}); err == nil {
		t.Fatal("missing --mirror/--base in git mode must be rejected")
	}
}

// TestWrapArgvSnapshotEmitsSnapshotDir proves the launch argv threads the
// materialized directory to agent-wrap and omits the clone flags.
func TestWrapArgvSnapshotEmitsSnapshotDir(t *testing.T) {
	jobDir := filepath.Join(t.TempDir(), "agent", "agent-snap.1")
	snap := filepath.Join(jobDir, "snapshot")
	argv := WrapArgv(Launch{
		Self:        "/usr/local/bin/spawn-node",
		Dir:         jobDir,
		Ask:         askL1(),
		SnapshotDir: snap,
		Engine:      []string{"claude", "-p", "do"},
	})
	joined := strings.Join(argv, "\n")
	if !strings.Contains(joined, "--snapshot-dir\n"+snap) {
		t.Fatalf("argv missing --snapshot-dir %s:\n%v", snap, argv)
	}
	if strings.Contains(joined, "--mirror") || strings.Contains(joined, "--base") {
		t.Fatalf("snapshot argv must omit mirror/base:\n%v", argv)
	}
	// With a workspace base the identity is carried as --base only.
	argv2 := WrapArgv(Launch{
		Self: "/usr/local/bin/spawn-node", Dir: jobDir, Ask: askL1(),
		SnapshotDir: snap, Base: strings.Repeat("a", 40), Engine: []string{"claude"},
	})
	joined2 := strings.Join(argv2, "\n")
	if !strings.Contains(joined2, "--base\n"+strings.Repeat("a", 40)) || strings.Contains(joined2, "--mirror") {
		t.Fatalf("snapshot-with-base argv wrong:\n%v", argv2)
	}
}

// TestR2ArgvSnapshotSkipsMirror proves r2Argv builds the snapshot launch
// without a Mirrors implementation (the checkpoint tree is the workspace).
func TestR2ArgvSnapshotSkipsMirror(t *testing.T) {
	jobDir := filepath.Join(t.TempDir(), "agent", "agent-snap2.2")
	snap := filepath.Join(jobDir, "snapshot")
	if err := os.MkdirAll(snap, 0o700); err != nil {
		t.Fatal(err)
	}
	e := &Executor{cfg: Config{Self: "/usr/local/bin/spawn-node", Logf: func(string, ...any) {}, Now: time.Now}}
	j := &Job{
		e:  e,
		g:  &proto.Grant{JobID: "agent-snap2", LeaseEpoch: 2},
		in: proto.AgentGrantInputs{Engine: "claude"},
		r2: &r2{dir: jobDir, snapshotDir: snap, ask: askL1(), session: "sess-snap"},
	}
	argv, err := j.r2Argv(nil)
	if err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(argv, " ")
	if !strings.Contains(joined, "--snapshot-dir "+snap) {
		t.Fatalf("r2Argv missing snapshot dir: %v", argv)
	}
	if strings.Contains(joined, "--mirror") {
		t.Fatalf("snapshot r2Argv must not hold a mirror: %v", argv)
	}
}
