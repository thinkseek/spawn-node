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
	h := Handoff{Base: strings.Repeat("a", 40), Head: strings.Repeat("b", 40), BundleBytes: int64(len(bundle)), BundleSHA256: proto.SHA256Hex(bundle)}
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
		ret, err := j.agentReturn()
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
	if _, err := j.agentReturn(); err == nil {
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
	go func() { _, err := j.agentReturn(); done <- err }()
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
	if _, err := j.agentReturn(); !errors.Is(err, ErrOutFile) {
		t.Fatalf("oversized handoff: %v", err)
	}
	j, out = r2Job(t)
	writeHandoff(t, out, []byte("bundle"))
	_ = os.WriteFile(filepath.Join(out, ReportFile), make([]byte, proto.MaxAgentReport+1), 0o600)
	if _, err := j.agentReturn(); !errors.Is(err, ErrOutFile) {
		t.Fatalf("oversized report: %v", err)
	}
	// A bundle whose size disagrees with handoff.json is refused, and the
	// original stays.
	j, out = r2Job(t)
	writeHandoff(t, out, []byte("bundle"))
	_ = os.WriteFile(filepath.Join(out, BundleFile), []byte("bundle and more"), 0o600)
	if _, err := j.agentReturn(); err == nil {
		t.Fatal("a mismatched bundle was accepted")
	}
	if _, err := os.Stat(filepath.Join(out, BundleFile)); err != nil {
		t.Fatal("a failed copy removed the original")
	}
	// The good case still works.
	j, out = r2Job(t)
	writeHandoff(t, out, []byte("bundle"))
	_ = os.WriteFile(filepath.Join(out, BundleFile), []byte("bundle"), 0o600)
	ret, err := j.agentReturn()
	if err != nil || ret.BundleBytes != 6 || ret.Report != "" {
		t.Fatalf("good: %+v %v", ret, err)
	}
}
