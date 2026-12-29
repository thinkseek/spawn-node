package agentexec

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"

	"github.com/thinkseek/spawn-node/heartbeat"
	"github.com/thinkseek/spawn-node/proto"
)

// Audit 188 P1-5: a prepareNative refusal removes the job from e.live and
// leaves both InFlight and Withheld clean.
func TestAudit188PrepareNativeRefusalClearsLive(t *testing.T) {
	srv := startFakeKeepServer(t)
	srv.nextKey = "sk-test-188"
	srv.nextLease = KeepLease{LeaseID: "l-188", EntryID: "e-188", Kind: "claude_proxy", BaseURL: "https://relay.test", APIKeyFile: "api_key"}
	zero := 0
	nativeDir := filepath.Join(t.TempDir(), "native")
	if err := os.MkdirAll(nativeDir, 0o700); err != nil {
		t.Fatal(err)
	}
	ex := newNativeTestExec(t, srv, &scriptHerdr{exitCode: &zero}, "claude", "claude-main", nativeDir, nil, nil)
	g := makeNativeGrant("j-188-0001", 1, "claude", "model-a", "spawn", &proto.NativeResumeSpec{
		Scope: "scope-A", SessionID: "sess-x", ContentSHA256: "sha256:" + strings.Repeat("0", 64),
	})
	_, err := ex.Start(g, filepath.Join(t.TempDir(), "r"))
	if !errors.Is(err, heartbeat.ErrRefused) || !strings.Contains(err.Error(), "cached transcript") {
		t.Fatalf("prepareNative refusal: err=%v", err)
	}
	if n := ex.InFlight(); n != 0 {
		t.Fatalf("InFlight after prepareNative refusal = %d, want 0", n)
	}
	if w := ex.Withheld(nil); len(w) != 0 {
		t.Fatalf("Withheld after prepareNative refusal = %v, want empty", w)
	}
	if dirs := ex.HeldJobDirs(); len(dirs) != 0 {
		t.Fatalf("HeldJobDirs after prepareNative refusal = %v, want empty", dirs)
	}
	if ex.used["agent_claude"] != 0 || len(ex.Faults()) != 0 {
		t.Fatalf("refusal leaked slot %v faults %v", ex.used, ex.Faults())
	}
}

// Audit 188 P1-6: an unavailable herdr endpoint refuses the grant before any
// runtime-2 charge, tier reservation, job dir, Keep lease or live entry exists.
func TestAudit188HerdrEndpointFailureLeaksNothing(t *testing.T) {
	srv := startFakeKeepServer(t)
	srv.nextKey = "sk-188"
	srv.nextLease = KeepLease{LeaseID: "l-herdr", EntryID: "e-188", Kind: "claude_proxy", BaseURL: "https://relay.test", APIKeyFile: "api_key"}
	workRoot := t.TempDir()
	ex := newKeepExec(t, srv, nil, "claude", "claude-main", func(c *Config) {
		c.WorkRoot = workRoot
		c.Herdr = nil
		c.HerdrSocket = filepath.Join(t.TempDir(), "missing.sock")
	})
	raw, _ := json.Marshal(proto.AgentGrantInputs{
		Engine: "claude", Model: "model-a", PromptMode: "interactive",
		Workspace: &proto.AgentWorkspace{Repo: "spawn", Base: strings.Repeat("a", 40)},
	})
	g := &proto.Grant{
		V: 1, JobID: "j-188-0002", LeaseEpoch: 1, NodeID: "node-188", Kind: proto.JobKindAgent,
		Cost: map[string]int64{"agent_claude": 1}, Inputs: raw,
	}
	_, err := ex.Start(g, filepath.Join(t.TempDir(), "r"))
	if !errors.Is(err, heartbeat.ErrRefused) {
		t.Fatalf("missing herdr endpoint: err=%v, want ErrRefused", err)
	}
	if ex.InFlight() != 0 || len(ex.Withheld(nil)) != 0 || len(ex.HeldJobDirs()) != 0 {
		t.Fatalf("herdr refusal leaked live state: inflight=%d withheld=%v held=%v", ex.InFlight(), ex.Withheld(nil), ex.HeldJobDirs())
	}
	if ex.used["agent_claude"] != 0 {
		t.Fatalf("herdr refusal leaked charge: %v", ex.used)
	}
	srv.mu.Lock()
	routes, released := slices.Clone(srv.leaseRoutes), slices.Clone(srv.releasedIDs)
	srv.mu.Unlock()
	if len(routes) != 0 || len(released) != 0 {
		t.Fatalf("herdr refusal touched Keep: leased %v released %v", routes, released)
	}
	if ents, err := os.ReadDir(workRoot); err != nil || len(ents) != 0 {
		t.Fatalf("herdr refusal left job files: %v %v", ents, err)
	}
}

// Audit 188 P2-15: t3ReadServerRuntimeSecure refuses symlinks, FIFOs and
// oversized runtime files, checking mode and owner on the opened fd.
func TestAudit188T3RuntimeSecureRead(t *testing.T) {
	valid := t.TempDir()
	writeRuntime(t, valid, 1234, 0, "http://127.0.0.1:1234", "")
	if rt, err := t3ReadServerRuntimeSecure(valid); err != nil || rt.Port != 1234 {
		t.Fatalf("valid runtime: %+v, %v", rt, err)
	}

	symHome := t.TempDir()
	if err := os.MkdirAll(filepath.Join(symHome, "userdata"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(valid, "userdata", "server-runtime.json"), filepath.Join(symHome, "userdata", "server-runtime.json")); err != nil {
		t.Fatal(err)
	}
	if _, err := t3ReadServerRuntimeSecure(symHome); err == nil {
		t.Fatal("symlinked server-runtime.json accepted")
	}

	dirHome := t.TempDir()
	if err := os.Symlink(filepath.Join(valid, "userdata"), filepath.Join(dirHome, "userdata")); err != nil {
		t.Fatal(err)
	}
	if _, err := t3ReadServerRuntimeSecure(dirHome); err == nil {
		t.Fatal("symlinked userdata directory accepted")
	}

	fifoHome := t.TempDir()
	if err := os.MkdirAll(filepath.Join(fifoHome, "userdata"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(filepath.Join(fifoHome, "userdata", "server-runtime.json"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := t3ReadServerRuntimeSecure(fifoHome); err == nil {
		t.Fatal("FIFO server-runtime.json accepted")
	}

	bigHome := t.TempDir()
	if err := os.MkdirAll(filepath.Join(bigHome, "userdata"), 0o700); err != nil {
		t.Fatal(err)
	}
	big := []byte(`{"version":1,"port":1234,"origin":"http://127.0.0.1:1234"}` + strings.Repeat(" ", t3ServerRuntimeMaxBytes))
	if err := os.WriteFile(filepath.Join(bigHome, "userdata", "server-runtime.json"), big, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := t3ReadServerRuntimeSecure(bigHome); err == nil || !strings.Contains(err.Error(), "too large") {
		t.Fatalf("oversized server-runtime.json: err=%v, want too large", err)
	}
}
