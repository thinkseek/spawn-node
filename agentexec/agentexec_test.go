package agentexec_test

import (
	"bufio"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/thinkseek/spawn-node/agentexec"
	"github.com/thinkseek/spawn-node/agentobs"
	"github.com/thinkseek/spawn-node/heartbeat"
	"github.com/thinkseek/spawn-node/internal/transport"
	"github.com/thinkseek/spawn-node/leases"
	"github.com/thinkseek/spawn-node/proto"
	"github.com/thinkseek/spawn-node/result"
)

type mockHerdrServer struct {
	sock string
	ln   net.Listener

	mu         sync.Mutex
	calls      []string
	runReqs    []map[string]any
	sentTexts  []string
	killed     []string
	screenText string
	alive      bool
	exitCode   *int
}

func startMockHerdr(t *testing.T) *mockHerdrServer {
	t.Helper()
	// Keep UDS path under /tmp to stay well below the 104-byte sun_path cap.
	dir, err := os.MkdirTemp("/tmp", "sp-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	sock := filepath.Join(dir, "hc.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	_ = os.Chmod(sock, 0o600)
	s := &mockHerdrServer{
		sock:       sock,
		ln:         ln,
		screenText: "claude > working on turn",
		alive:      true,
	}
	t.Cleanup(func() { _ = ln.Close() })

	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go s.serveConn(c)
		}
	}()
	return s
}

func (s *mockHerdrServer) serveConn(c net.Conn) {
	defer c.Close()
	sc := bufio.NewScanner(c)
	for sc.Scan() {
		var req struct {
			JSONRPC string         `json:"jsonrpc"`
			ID      any            `json:"id"`
			Method  string         `json:"method"`
			Params  map[string]any `json:"params"`
		}
		if err := json.Unmarshal(sc.Bytes(), &req); err != nil {
			return
		}
		s.mu.Lock()
		s.calls = append(s.calls, req.Method)
		var res any
		switch req.Method {
		case "server.status":
			res = map[string]any{"generation": 1, "session": "spawn", "version": "herdr-0.9.0"}
		case "terminal.list":
			res = []string{"a-agent01"}
		case "terminal.run":
			s.runReqs = append(s.runReqs, req.Params)
			res = map[string]any{"address": "a-agent01"}
		case "terminal.send":
			if txt, ok := req.Params["text"].(string); ok {
				s.sentTexts = append(s.sentTexts, txt)
			}
			res = map[string]any{"ok": true}
		case "terminal.get":
			res = map[string]any{"address": "a-agent01", "alive": s.alive, "exit": s.exitCode, "pid": 4242}
		case "terminal.read":
			res = map[string]any{"text": s.screenText}
		case "terminal.kill", "terminal.rm":
			if req.Method == "terminal.kill" {
				if addr, ok := req.Params["terminal"].(string); ok {
					s.killed = append(s.killed, addr)
				}
				s.alive = false
				zero := 0
				s.exitCode = &zero
			}
			res = map[string]any{"ok": true}
		default:
			res = map[string]any{}
		}
		s.mu.Unlock()

		b, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": req.ID, "result": res})
		_, _ = c.Write(append(b, '\n'))
	}
}

type fakeSigner struct {
	priv   ed25519.PrivateKey
	nodeID string
	bootID string
	seq    uint64
	mu     sync.Mutex
}

func (f *fakeSigner) NewRequest(method, target string, body []byte) (*proto.SignedRequest, error) {
	f.mu.Lock()
	f.seq++
	seq := f.seq
	f.mu.Unlock()
	return proto.NewSignedRequest(f.priv, method, target, f.nodeID, f.bootID, seq, uint64(time.Now().UnixMilli()), body)
}

func TestLocalTerminalNameAndZeroDatabaseEnv(t *testing.T) {
	for _, id := range []string{"agent-0123456789", "job.alpha_beta", "weird/slash:char"} {
		term := agentexec.LocalTerminalName(id)
		if !proto.ValidNodeLocalTerminal(term) {
			t.Fatalf("LocalTerminalName(%q) = %q failed ValidNodeLocalTerminal", id, term)
		}
	}
	if err := agentexec.CheckZeroDatabaseEnv([]string{"HOME=/tmp", "SPAWN_AGENT_MODEL=sonnet"}); err != nil {
		t.Fatalf("clean env rejected: %v", err)
	}
	if err := agentexec.CheckZeroDatabaseEnv([]string{"SPAWN_DATABASE_URL=postgres://x"}); err == nil {
		t.Fatal("expected DATABASE_URL rejection")
	}
}

func TestProbeHerdrAndEngine(t *testing.T) {
	srv := startMockHerdr(t)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	hp := agentexec.ProbeHerdr(ctx, srv.sock)
	if !hp.OK || hp.Generation != 1 || hp.Version != "herdr-0.9.0" {
		t.Fatalf("ProbeHerdr = %+v", hp)
	}

	ep := agentexec.ProbeEngine(ctx, "sh", "/bin/true")
	if !ep.OK {
		t.Fatalf("ProbeEngine(/bin/true) failed: %+v", ep)
	}
	epBad := agentexec.ProbeEngine(ctx, "claude", "/nonexistent-claude-bin-xyz")
	if epBad.OK {
		t.Fatalf("expected missing binary probe to fail: %+v", epBad)
	}
}

func TestAgentExecutorLifecycleEpochDrainAndEvents(t *testing.T) {
	hc := startMockHerdr(t)

	_, primPriv, _ := ed25519.GenerateKey(rand.Reader)
	primPub := primPriv.Public().(ed25519.PublicKey)
	_, nodePriv, _ := ed25519.GenerateKey(rand.Reader)
	nodePub := nodePriv.Public().(ed25519.PublicKey)
	signer := &fakeSigner{priv: nodePriv, nodeID: proto.KeyID(nodePub), bootID: strings.Repeat("a", 32)}

	var (
		mu          sync.Mutex
		pushedBatch []proto.AgentEventsPush
	)
	gwSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b := make([]byte, r.ContentLength)
		_, _ = r.Body.Read(b)
		var push proto.AgentEventsPush
		_ = json.Unmarshal(b, &push)
		mu.Lock()
		pushedBatch = append(pushedBatch, push)
		mu.Unlock()

		seq, _ := proto.ParseDecimal(r.Header.Get(proto.HeaderNodeSeq))
		env := proto.Envelope{NodeID: signer.nodeID, BootID: signer.bootID, Seq: seq}
		ans, _ := json.Marshal(proto.AgentEventsAnswer{
			V:               1,
			ServerTimeMs:    uint64(time.Now().UnixMilli()),
			TerminalAddress: "n252/" + push.Terminal,
			Received:        uint64(len(push.Events)),
			Inserted:        uint64(len(push.Events)),
		})
		hdr, _ := proto.SignResponse(primPriv, env, 200, uint64(time.Now().UnixMilli()), ans)
		for k, vals := range hdr {
			w.Header()[k] = vals
		}
		w.WriteHeader(200)
		_, _ = w.Write(ans)
	}))
	defer gwSrv.Close()

	gw, _ := transport.ParseGateway(gwSrv.URL, gwSrv.Client())
	cs, err := agentobs.OpenCursorStore(filepath.Join(t.TempDir(), agentobs.CursorsFile))
	if err != nil {
		t.Fatal(err)
	}
	pusher, err := agentobs.NewPusher(agentobs.PusherConfig{
		Gateway: gw,
		Signer:  signer,
		Primary: primPub,
		CellID:  "c0",
		Cursors: cs,
	})
	if err != nil {
		t.Fatal(err)
	}

	finishedCh := make(chan proto.JobEpoch, 1)
	exec, err := agentexec.New(agentexec.Config{
		WorkRoot:     t.TempDir(),
		Host:         "n252",
		Node:         "n252",
		Tier:         "host-pty",
		BootID:       signer.bootID,
		Capacities:   map[string]int64{"agent_claude": 1},
		Engines:      map[string]string{"claude": "/bin/true"},
		PollInterval: 30 * time.Millisecond,
		HerdrSocket:  hc.sock,
		Pusher:       pusher,
		Cursors:      cs,
		OnFinished:   func(je proto.JobEpoch) { finishedCh <- je },
	})
	if err != nil {
		t.Fatal(err)
	}

	resDir := t.TempDir()
	inputsJSON, _ := json.Marshal(proto.AgentGrantInputs{
		Engine:                "claude",
		Terminal:              "t7",
		SnapshotDigest:        "sha256:" + strings.Repeat("b", 64),
		ResumeNativeSessionID: "nat-prev-9",
		InitialPrompt:         "continue task",
		TurnTimeoutS:          7200,
	})
	grant := &proto.Grant{
		V:          1,
		JobID:      "agent-01234567",
		LeaseEpoch: 2,
		NodeID:     signer.nodeID,
		Kind:       proto.JobKindAgent,
		ExpiresMs:  uint64(time.Now().Add(15 * time.Second).UnixMilli()), // short 15s TTL vs 7200s Turn timeout
		Cost:       map[string]int64{"agent_claude": 1},
		TimeoutS:   7200,
		Inputs:     inputsJSON,
		Env:        map[string]string{"SPAWN_AGENT_MODEL": "sonnet"},
	}

	job, err := exec.Start(grant, resDir)
	if err != nil {
		t.Fatalf("exec.Start: %v", err)
	}

	// Capacity exhausted on second concurrent agent grant.
	if _, err := exec.Start(grant, t.TempDir()); !errors.Is(err, heartbeat.ErrRefused) {
		t.Fatalf("expected second concurrent agent grant to return ErrRefused, got %v", err)
	}

	// Wait until mock spawn-hc received terminal.run + terminal.send, then trigger Epoch Drain.
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		hc.mu.Lock()
		nRun, nSend := len(hc.runReqs), len(hc.sentTexts)
		hc.mu.Unlock()
		if nRun > 0 && nSend > 0 {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}

	drainer, ok := job.(leases.Drainer)
	if !ok {
		t.Fatal("agentexec.Job must implement leases.Drainer")
	}
	drainer.RequestDrain(time.Now().Add(350 * time.Millisecond))

	select {
	case <-job.Done():
	case <-time.After(5 * time.Second):
		t.Fatal("job did not finish after RequestDrain")
	}
	select {
	case fin := <-finishedCh:
		if fin.JobID != grant.JobID || fin.LeaseEpoch != 2 {
			t.Fatalf("unexpected finished epoch: %+v", fin)
		}
	case <-time.After(time.Second):
		t.Fatal("OnFinished not invoked on clean handoff")
	}

	// Verify meta.json carries exit_code == 0 and AgentHandoff.
	metaLine, err := os.ReadFile(filepath.Join(resDir, result.MetaFile))
	if err != nil {
		t.Fatalf("read meta.json: %v", err)
	}
	var meta result.Meta
	if err := json.Unmarshal(metaLine, &meta); err != nil {
		t.Fatalf("unmarshal meta: %v", err)
	}
	if meta.ExitCode == nil || *meta.ExitCode != 0 {
		t.Fatalf("meta.ExitCode = %v, want 0", meta.ExitCode)
	}
	if meta.AgentHandoff == nil || meta.AgentHandoff.HandoffReason != "drain" ||
		meta.AgentHandoff.Terminal != "t7" || meta.AgentHandoff.NativeSessionID != "nat-prev-9" ||
		meta.AgentHandoff.WorkspaceSnapshotDigest == "" || meta.AgentHandoff.LatestKey == "" {
		t.Fatalf("unexpected AgentHandoff: %+v", meta.AgentHandoff)
	}
	if _, err := os.Stat(filepath.Join(resDir, "log")); err != nil {
		t.Fatalf("expected <resultDir>/log file: %v", err)
	}

	// Verify events pushed with single-segment local terminal "t7".
	mu.Lock()
	defer mu.Unlock()
	if len(pushedBatch) == 0 {
		t.Fatal("expected flushed agent-events batches on drain")
	}
	for _, b := range pushedBatch {
		if b.Terminal != "t7" {
			t.Fatalf("batch terminal = %q, want node-local t7", b.Terminal)
		}
	}
}
