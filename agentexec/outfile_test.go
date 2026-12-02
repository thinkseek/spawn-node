package agentexec

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/thinkseek/spawn-node/proto"
	"github.com/thinkseek/spawn-node/result"
)

// r2Job is a finished runtime-2 job whose out/ the test fills.
func r2Job(t *testing.T) (*Job, string) {
	t.Helper()
	root := t.TempDir()
	dir := filepath.Join(root, "job.1")
	if err := os.MkdirAll(OutDir(dir), 0o700); err != nil {
		t.Fatal(err)
	}
	res := filepath.Join(root, "result")
	_ = os.MkdirAll(res, 0o700)
	base := strings.Repeat("a", 40)
	return &Job{dir: res, in: proto.AgentGrantInputs{Workspace: &proto.AgentWorkspace{Repo: "spawn", Base: base}},
		r2: &r2{dir: dir}}, OutDir(dir)
}

func writeHandoff(t *testing.T, out string, bundle []byte) {
	t.Helper()
	zero := 0
	h := Handoff{Base: strings.Repeat("a", 40), Head: strings.Repeat("b", 40), BundleBytes: int64(len(bundle)), BundleSHA256: proto.SHA256Hex(bundle), EngineExit: &zero}
	b, _ := json.Marshal(h)
	if err := os.WriteFile(filepath.Join(out, HandoffFile), b, 0o600); err != nil {
		t.Fatal(err)
	}
}

// The daemon never follows an agent-made symlink out of out/: not for
// handoff.json, the report or the bundle.
func TestOutRefusesSymlinks(t *testing.T) {
	host := filepath.Join(t.TempDir(), "node.key")
	if err := os.WriteFile(host, []byte("SECRET"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{HandoffFile, ReportFile, BundleFile} {
		j, out := r2Job(t)
		writeHandoff(t, out, []byte("bundle"))
		_ = os.WriteFile(filepath.Join(out, ReportFile), []byte("r"), 0o600)
		_ = os.WriteFile(filepath.Join(out, BundleFile), []byte("bundle"), 0o600)
		_ = os.Remove(filepath.Join(out, name))
		if err := os.Symlink(host, filepath.Join(out, name)); err != nil {
			t.Fatal(err)
		}
		ret, _, err := j.agentReturn()
		if err == nil || ret != nil {
			t.Fatalf("%s as a symlink to a host file: %+v %v", name, ret, err)
		}
		if b, _ := os.ReadFile(filepath.Join(j.dir, "bundle")); strings.Contains(string(b), "SECRET") {
			t.Fatal("a host file reached the result")
		}
	}
	// out/ itself replaced by a symlink.
	j, out := r2Job(t)
	_ = os.RemoveAll(out)
	if err := os.Symlink(filepath.Dir(host), out); err != nil {
		t.Fatal(err)
	}
	if _, _, err := j.agentReturn(); err == nil {
		t.Fatal("out/ as a symlink was read")
	}
}

// A FIFO never blocks the daemon, and an oversized file is refused before
// it is read.
func TestOutRefusesFIFOAndOversize(t *testing.T) {
	j, out := r2Job(t)
	if err := syscall.Mkfifo(filepath.Join(out, HandoffFile), 0o600); err != nil {
		t.Skipf("mkfifo: %v", err)
	}
	done := make(chan error, 1)
	go func() { _, _, err := j.agentReturn(); done <- err }()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("a FIFO handoff was read")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the daemon blocked on a FIFO")
	}
	j, out = r2Job(t)
	if err := os.WriteFile(filepath.Join(out, HandoffFile), make([]byte, MaxHandoffBytes+1), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := j.agentReturn(); !errors.Is(err, ErrOutFile) {
		t.Fatalf("oversized handoff: %v", err)
	}
	j, out = r2Job(t)
	writeHandoff(t, out, []byte("bundle"))
	_ = os.WriteFile(filepath.Join(out, ReportFile), make([]byte, proto.MaxAgentReport+1), 0o600)
	if _, _, err := j.agentReturn(); !errors.Is(err, ErrOutFile) {
		t.Fatalf("oversized report: %v", err)
	}
	// A bundle whose size disagrees with handoff.json is refused, and the
	// original stays.
	j, out = r2Job(t)
	writeHandoff(t, out, []byte("bundle"))
	_ = os.WriteFile(filepath.Join(out, BundleFile), []byte("bundle and more"), 0o600)
	if _, _, err := j.agentReturn(); err == nil {
		t.Fatal("a mismatched bundle was accepted")
	}
	if _, err := os.Stat(filepath.Join(out, BundleFile)); err != nil {
		t.Fatal("a failed copy removed the original")
	}
	// The good case still works.
	j, out = r2Job(t)
	writeHandoff(t, out, []byte("bundle"))
	_ = os.WriteFile(filepath.Join(out, BundleFile), []byte("bundle"), 0o600)
	ret, _, err := j.agentReturn()
	if err != nil || ret.BundleBytes != 6 || ret.Report != "" {
		t.Fatalf("good: %+v %v", ret, err)
	}
}

// H1 (round 3): out is opened relative to the job directory's own root:
// an out that is a symlink, even to another directory inside the job
// directory, is refused.
func TestOutRefusesSymlinkedOutInsideJobDir(t *testing.T) {
	j, out := r2Job(t)
	jobDir := filepath.Dir(out)
	other := filepath.Join(jobDir, "l1")
	if err := os.MkdirAll(other, 0o700); err != nil {
		t.Fatal(err)
	}
	writeHandoff(t, other, nil)
	if err := os.RemoveAll(out); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("l1", out); err != nil {
		t.Fatal(err)
	}
	if _, _, err := j.agentReturn(); !errors.Is(err, ErrOutFile) {
		t.Fatalf("a symlinked out inside the job directory: %v", err)
	}
}

// H5 (round 3): a hand-back the wrapper completed before the daemon died
// becomes the job's result (meta with agent_return and the engine's exit,
// the bundle, a log saying so); without the engine's exit status, or
// without a hand-back, nothing is recovered and no result is left.
func TestRecoverHandBack(t *testing.T) {
	root := t.TempDir()
	jobDir := filepath.Join(root, "job.1")
	out := OutDir(jobDir)
	if err := os.MkdirAll(out, 0o700); err != nil {
		t.Fatal(err)
	}
	bundle := []byte("bundle")
	exit := 3
	h := Handoff{Base: strings.Repeat("a", 40), Head: strings.Repeat("b", 40), BundleBytes: int64(len(bundle)), BundleSHA256: proto.SHA256Hex(bundle), EngineExit: &exit}
	b, _ := json.Marshal(h)
	_ = os.WriteFile(filepath.Join(out, HandoffFile), b, 0o600)
	_ = os.WriteFile(filepath.Join(out, BundleFile), bundle, 0o600)
	_ = os.WriteFile(filepath.Join(out, ReportFile), []byte("did it\n"), 0o600)
	inputs, _ := json.Marshal(proto.AgentGrantInputs{Engine: "claude", Workspace: &proto.AgentWorkspace{Repo: "spawn", Base: h.Base}})
	g := &proto.Grant{V: 1, JobID: "agent-0123456789", LeaseEpoch: 1, Kind: proto.JobKindAgent, Inputs: inputs}
	resDir := filepath.Join(root, "results", "agent-0123456789.1")
	_ = os.MkdirAll(resDir, 0o700)
	_ = os.WriteFile(filepath.Join(resDir, "log"), []byte("partial log of the dead run"), 0o600)
	if _, err := RecoverHandBack(jobDir, resDir, g, result.Env{}); err == nil {
		t.Fatal("recovered a hand-back whose usage was never acknowledged")
	}
	if err := markUsageAcked(jobDir); err != nil {
		t.Fatal(err)
	}
	code, err := RecoverHandBack(jobDir, resDir, g, result.Env{Host: "n252", Node: "n252", Tier: "t"})
	if err != nil || code != 3 {
		t.Fatalf("recover: %d %v", code, err)
	}
	line, err := os.ReadFile(filepath.Join(resDir, result.MetaFile))
	if err != nil {
		t.Fatal(err)
	}
	var m result.Meta
	if err := json.Unmarshal(line, &m); err != nil || m.ExitCode == nil || *m.ExitCode != 3 || m.AgentReturn == nil ||
		m.AgentReturn.Head != h.Head || m.AgentReturn.Report != "did it\n" || m.WrapperError != "" {
		t.Fatalf("meta: %s %v", line, err)
	}
	if got, _ := os.ReadFile(filepath.Join(resDir, result.BundleFile)); string(got) != "bundle" {
		t.Fatal("bundle not recovered")
	}
	if got, _ := os.ReadFile(filepath.Join(resDir, "log")); string(got) != RecoveredLog || m.LogSHA256 != proto.SHA256Hex(got) {
		t.Fatalf("log %q", got)
	}
	if _, err := os.Stat(filepath.Join(out, HandoffFile)); err != nil {
		t.Fatal("the original hand-back was consumed")
	}
	// A result already there is kept verbatim (a second recovery).
	if code, err := RecoverHandBack(jobDir, resDir, g, result.Env{}); err != nil || code != 3 {
		t.Fatalf("second recovery: %d %v", code, err)
	}
	if again, _ := os.ReadFile(filepath.Join(resDir, result.MetaFile)); string(again) != string(line) {
		t.Fatal("an existing meta.json was rewritten")
	}
	_ = os.RemoveAll(resDir)
	// An older wrapper's handoff (no engine_exit): not recovered.
	h.EngineExit = nil
	b, _ = json.Marshal(h)
	_ = os.WriteFile(filepath.Join(out, HandoffFile), b, 0o600)
	if _, err := RecoverHandBack(jobDir, resDir, g, result.Env{}); err == nil {
		t.Fatal("a hand-back without the engine's exit was recovered")
	}
	if _, err := os.Stat(resDir); !os.IsNotExist(err) {
		t.Fatal("a failed recovery left a result directory")
	}
	_ = os.Remove(filepath.Join(out, HandoffFile))
	if _, err := RecoverHandBack(jobDir, resDir, g, result.Env{}); err == nil {
		t.Fatal("no hand-back, yet recovered")
	}
}

// P1-4: a sandbox_failed result the live path persisted before the crash
// is never replaced by a recovered agent_return, even with a complete,
// acknowledged hand-back.
func TestRecoverKeepsPersistedSandboxFailed(t *testing.T) {
	root := t.TempDir()
	jobDir := filepath.Join(root, "job.2")
	out := OutDir(jobDir)
	if err := os.MkdirAll(out, 0o700); err != nil {
		t.Fatal(err)
	}
	exit := 0
	base := strings.Repeat("a", 40)
	b, _ := json.Marshal(Handoff{Base: base, Head: base, BundleSHA256: proto.EmptySHA256Hex, EngineExit: &exit})
	_ = os.WriteFile(filepath.Join(out, HandoffFile), b, 0o600)
	if err := markUsageAcked(jobDir); err != nil {
		t.Fatal(err)
	}
	inputs, _ := json.Marshal(proto.AgentGrantInputs{Engine: "claude", Workspace: &proto.AgentWorkspace{Repo: "spawn", Base: base}})
	g := &proto.Grant{V: 1, JobID: "agent-0123456789", LeaseEpoch: 2, Kind: proto.JobKindAgent, Inputs: inputs}
	resDir := filepath.Join(root, "results", "agent-0123456789.2")
	_ = os.MkdirAll(resDir, 0o700)
	logText := []byte("usage not delivered\n")
	_ = os.WriteFile(filepath.Join(resDir, "log"), logText, 0o600)
	failed, err := result.Meta{V: 1, JobID: g.JobID, LeaseEpoch: 2, WrapperError: result.WrapSandboxFailed,
		LogBytes: int64(len(logText)), StdoutBytes: int64(len(logText)), LogSHA256: proto.SHA256Hex(logText)}.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	if err := result.WriteMeta(resDir, failed); err != nil {
		t.Fatal(err)
	}
	code, err := RecoverHandBack(jobDir, resDir, g, result.Env{})
	if err != nil || code != -1 {
		t.Fatalf("recover: %d %v", code, err)
	}
	if got, _ := os.ReadFile(filepath.Join(resDir, result.MetaFile)); string(got) != string(failed) {
		t.Fatalf("sandbox_failed meta replaced: %s", got)
	}
	if got, _ := os.ReadFile(filepath.Join(resDir, "log")); string(got) != "usage not delivered\n" {
		t.Fatal("the persisted log was replaced")
	}
}

// P1-4: the acknowledgement marker is durable and sits where only the node
// writes; a symlink in its place is not an acknowledgement.
func TestUsageAckedMarker(t *testing.T) {
	dir := t.TempDir()
	if usageAcked(dir) {
		t.Fatal("acked before marking")
	}
	if err := markUsageAcked(dir); err != nil {
		t.Fatal(err)
	}
	if !usageAcked(dir) {
		t.Fatal("marker not seen")
	}
	if _, err := os.Stat(filepath.Join(dir, UsageAckedFile+".part")); !os.IsNotExist(err) {
		t.Fatal("temporary marker left behind")
	}
	other := t.TempDir()
	if err := os.Symlink(filepath.Join(dir, UsageAckedFile), filepath.Join(other, UsageAckedFile)); err != nil {
		t.Fatal(err)
	}
	if usageAcked(other) {
		t.Fatal("a symlinked marker counted")
	}
}

// P2-5: a persisted result counts only when its files match it: a log (or
// a returned bundle) that does not is no result.
func TestPersistedResultChecksFiles(t *testing.T) {
	dir := t.TempDir()
	logText := []byte("done\n")
	bundle := []byte("bundle-bytes")
	exit := 4
	base := strings.Repeat("a", 40)
	line, err := result.Meta{V: 1, JobID: "agent-0123456789", LeaseEpoch: 5, ExitCode: &exit,
		LogBytes: int64(len(logText)), StdoutBytes: int64(len(logText)), LogSHA256: proto.SHA256Hex(logText),
		AgentReturn: &result.AgentReturn{Base: base, Head: strings.Repeat("b", 40), BundleBytes: int64(len(bundle)), BundleSHA256: proto.SHA256Hex(bundle)},
	}.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	_ = result.WriteMeta(dir, line)
	_ = os.WriteFile(filepath.Join(dir, "log"), logText, 0o600)
	if _, ok := PersistedResult(dir, "agent-0123456789", 5); ok {
		t.Fatal("a result without its bundle counted")
	}
	_ = os.WriteFile(filepath.Join(dir, result.BundleFile), bundle, 0o600)
	// Round 8 (P1-2): agent_return persisted without the job's usage
	// acknowledgement is never a result.
	jobDir, other := t.TempDir(), t.TempDir()
	if _, ok := PersistedResult(dir, "agent-0123456789", 5); ok {
		t.Fatal("an agent_return without any job directory counted")
	}
	if _, ok := PersistedResult(dir, "agent-0123456789", 5, other, jobDir); ok {
		t.Fatal("an agent_return without usage.acked counted")
	}
	if err := markUsageAcked(jobDir); err != nil {
		t.Fatal(err)
	}
	if code, ok := PersistedResult(dir, "agent-0123456789", 5, other, jobDir); !ok || code != 4 {
		t.Fatalf("complete result: %d %v", code, ok)
	}
	if _, ok := PersistedResult(dir, "agent-0123456789", 6, jobDir); ok {
		t.Fatal("another epoch's result counted")
	}
	_ = os.WriteFile(filepath.Join(dir, "log"), []byte("tampered\n"), 0o600)
	if _, ok := PersistedResult(dir, "agent-0123456789", 5, jobDir); ok {
		t.Fatal("a log not matching its meta counted")
	}
}

// A stray NUL in the agent's report never costs it its committed bundle:
// the wrapper drops it writing out/report, and the node drops one an
// agent wrote there itself, so the result is delivered with a report that
// meets the wire contract (no NUL).
func TestReportNULDroppedNotFatal(t *testing.T) {
	root := t.TempDir()
	ws := filepath.Join(root, "ws")
	_ = os.MkdirAll(filepath.Join(ws, ".spawn"), 0o700)
	_ = os.WriteFile(filepath.Join(ws, ".spawn", "report.md"), []byte("did\x00 it\x00\n"), 0o600)
	dst := filepath.Join(root, "report")
	if err := writeReport(ws, dst); err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(dst); string(got) != "did it\n" {
		t.Fatalf("wrapper report %q", got)
	}

	jobDir := filepath.Join(root, "job.1")
	out := OutDir(jobDir)
	if err := os.MkdirAll(out, 0o700); err != nil {
		t.Fatal(err)
	}
	bundle := []byte("bundle")
	base, head := strings.Repeat("a", 40), strings.Repeat("b", 40)
	zero := 0
	b, _ := json.Marshal(Handoff{Base: base, Head: head, BundleBytes: int64(len(bundle)), BundleSHA256: proto.SHA256Hex(bundle), EngineExit: &zero})
	_ = os.WriteFile(filepath.Join(out, HandoffFile), b, 0o600)
	_ = os.WriteFile(filepath.Join(out, BundleFile), bundle, 0o600)
	_ = os.WriteFile(filepath.Join(out, ReportFile), []byte("\x00written by the agent\x00\n"), 0o600)
	resDir := filepath.Join(root, "result")
	_ = os.MkdirAll(resDir, 0o700)
	ret, _, _, err := handBack(jobDir, resDir, base)
	if err != nil {
		t.Fatalf("a NUL in the report discarded the hand-back: %v", err)
	}
	if ret.Report != "written by the agent\n" || ret.Head != head {
		t.Fatalf("agent_return %+v", ret)
	}
	line, err := result.Meta{V: 1, JobID: "agent-0123456789", LeaseEpoch: 1, LogSHA256: proto.EmptySHA256Hex, AgentReturn: ret}.Marshal()
	if err != nil || strings.Contains(string(line), `\u0000`) {
		t.Fatalf("meta %s %v", line, err)
	}
	if got, _ := os.ReadFile(filepath.Join(resDir, result.BundleFile)); string(got) != "bundle" {
		t.Fatal("bundle not delivered")
	}
}
