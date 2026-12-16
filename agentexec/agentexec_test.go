package agentexec_test

import (
	"bufio"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
	"unicode/utf8"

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
		case "hello":
			res = map[string]any{"generation": 1, "version": "0.1.22", "core": map[string]any{"id": "herdr-core", "name": "herdr-core"}}
		case "server.status":
			res = map[string]any{"session": "spawn", "version": "herdr-0.9.0"}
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

func makeFakeEngineBin(t *testing.T, name, scriptBody string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(p, []byte("#!/bin/sh\n"+scriptBody+"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestProbeHerdrAndEngine(t *testing.T) {
	srv := startMockHerdr(t)
	hCtx, hCancel := context.WithTimeout(context.Background(), 15*time.Second)
	hp := agentexec.ProbeHerdr(hCtx, srv.sock)
	hCancel()
	if !hp.OK || hp.Generation != 1 || hp.Version != "0.1.22" {
		t.Fatalf("ProbeHerdr = %+v", hp)
	}

	okBin := makeFakeEngineBin(t, "claude", `echo "claude 1.2.3"`)
	okCtx, okCancel := context.WithTimeout(context.Background(), 15*time.Second)
	ep := agentexec.ProbeEngine(okCtx, "claude", okBin)
	okCancel()
	if !ep.OK || ep.Version != "claude 1.2.3" {
		t.Fatalf("ProbeEngine(%s) failed: %+v", okBin, ep)
	}
	badCtx, badCancel := context.WithTimeout(context.Background(), 15*time.Second)
	epBad := agentexec.ProbeEngine(badCtx, "claude", "/nonexistent-claude-bin-xyz")
	badCancel()
	if epBad.OK {
		t.Fatalf("expected missing binary probe to fail: %+v", epBad)
	}
}

func TestAgentExecutorLifecycleEpochDrainAndEvents(t *testing.T) {
	hc := startMockHerdr(t)
	claudeBin := makeFakeEngineBin(t, "claude", `echo "claude 1.2.3"`)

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
		b, _ := io.ReadAll(r.Body)
		var push proto.AgentEventsPush
		_ = json.Unmarshal(b, &push)
		mu.Lock()
		pushedBatch = append(pushedBatch, push)
		mu.Unlock()

		nowMs := uint64(time.Now().UnixMilli())
		seq, _ := proto.ParseDecimal(r.Header.Get(proto.HeaderNodeSeq))
		env := proto.Envelope{NodeID: signer.nodeID, BootID: signer.bootID, Seq: seq}
		ans, _ := json.Marshal(proto.AgentEventsAnswer{
			V:               1,
			ServerTimeMs:    nowMs,
			TerminalAddress: "n252/" + push.Terminal,
			Received:        uint64(len(push.Events)),
			Inserted:        uint64(len(push.Events)),
		})
		hdr, _ := proto.SignResponse(primPriv, env, 200, nowMs, ans)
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
		Engines:      map[string]string{"claude": claudeBin},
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
	if pp, ok := job.(leases.PhaseProvider); !ok || !proto.ValidLeasePhase(pp.Phase()) {
		t.Fatalf("Job must expose valid closed LeasePhase, got %#v", job)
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
	if pp := job.(leases.PhaseProvider); pp.Phase() != proto.PhaseCollecting {
		t.Fatalf("finished phase = %q, want %q", pp.Phase(), proto.PhaseCollecting)
	}
	select {
	case fin := <-finishedCh:
		if fin.JobID != grant.JobID || fin.LeaseEpoch != 2 {
			t.Fatalf("unexpected finished epoch: %+v", fin)
		}
	case <-time.After(time.Second):
		t.Fatal("OnFinished not invoked on clean handoff")
	}

	// Verify meta.json reports wrapper_error=agent_drained (ExitCode=nil) and AgentHandoff.
	metaLine, err := os.ReadFile(filepath.Join(resDir, result.MetaFile))
	if err != nil {
		t.Fatalf("read meta.json: %v", err)
	}
	var meta result.Meta
	if err := json.Unmarshal(metaLine, &meta); err != nil {
		t.Fatalf("unmarshal meta: %v", err)
	}
	if meta.ExitCode != nil {
		t.Fatalf("drained meta.ExitCode = %v, want nil (must not look like exit 0 success)", *meta.ExitCode)
	}
	if meta.WrapperError != result.WrapAgentDrained {
		t.Fatalf("drained meta.WrapperError = %q, want %q", meta.WrapperError, result.WrapAgentDrained)
	}
	if meta.AgentHandoff == nil || meta.AgentHandoff.HandoffReason != "drain" ||
		meta.AgentHandoff.Terminal != "t7" || meta.AgentHandoff.NativeSessionID != "nat-prev-9" ||
		meta.AgentHandoff.LatestKey == "" {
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

func TestProbeEngineRedactsSecretsInFailureOutput(t *testing.T) {
	badBin := makeFakeEngineBin(t, "claude", `echo "auth failure Authorization: Bearer topsecret_engine_token_999" >&2; exit 2`)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	ep := agentexec.ProbeEngine(ctx, "claude", badBin)
	if ep.OK {
		t.Fatalf("expected failing engine binary to fail probe: %+v", ep)
	}
	if strings.Contains(ep.Error, "topsecret_engine_token_999") {
		t.Fatalf("ProbeEngine leaked secret token in error: %q", ep.Error)
	}
	if !strings.Contains(ep.Error, agentobs.Redacted) {
		t.Fatalf("expected %s in ProbeEngine error: %q", agentobs.Redacted, ep.Error)
	}
}

func TestDiscoverHerdrSocketsEnforcesOwnerAndPermissions(t *testing.T) {
	// Keep socket path short inside /tmp (< 104-byte sun_path limit on Linux and Darwin).
	tmpShort, err := os.MkdirTemp("/tmp", "sp-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(tmpShort) })

	xdgDir := filepath.Join(tmpShort, "xdg")
	hDir := filepath.Join(xdgDir, "herdr-core")
	if err := os.MkdirAll(hDir, 0o700); err != nil {
		t.Fatal(err)
	}
	goodSock := filepath.Join(hDir, "spawn.sock")
	ln, err := net.Listen("unix", goodSock)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	if err := os.Chmod(goodSock, 0o600); err != nil {
		t.Fatal(err)
	}

	env := []string{"XDG_RUNTIME_DIR=" + xdgDir}
	// Good 0700 dir + 0600 socket succeeds (prioritized before fallback host sockets).
	got := agentexec.DiscoverHerdrSockets(env)
	if len(got) == 0 || got[0] != goodSock {
		t.Fatalf("DiscoverHerdrSockets(good) = %v, want first=%q", got, goodSock)
	}
	// Insecure socket mode 0666 rejected.
	_ = os.Chmod(goodSock, 0o666)
	if got := agentexec.DiscoverHerdrSockets(env); slices.Contains(got, goodSock) {
		t.Fatalf("DiscoverHerdrSockets accepted world-writable socket: %v", got)
	}
	_ = os.Chmod(goodSock, 0o600)
	// Insecure parent directory mode 0755 rejected.
	_ = os.Chmod(hDir, 0o755)
	if got := agentexec.DiscoverHerdrSockets(env); slices.Contains(got, goodSock) {
		t.Fatalf("DiscoverHerdrSockets accepted group/world-readable dir: %v", got)
	}
	_ = os.Chmod(hDir, 0o700)

	// Explicit symlink socket rejected.
	symSock := filepath.Join(tmpShort, "sym.sock")
	if err := os.Symlink(goodSock, symSock); err != nil {
		t.Fatal(err)
	}
	if got := agentexec.DiscoverHerdrSockets([]string{"SPAWN_HERDR_SOCKET=" + symSock}); slices.Contains(got, symSock) {
		t.Fatalf("DiscoverHerdrSockets accepted symlink: %v", got)
	}
}

func TestHerdrClientRejectsOversizedResponse(t *testing.T) {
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
	t.Cleanup(func() { _ = ln.Close() })
	_ = os.Chmod(sock, 0o600)

	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		_, _ = bufio.NewReader(c).ReadBytes('\n')
		big := `{"jsonrpc":"2.0","id":1,"result":{"version":"` + strings.Repeat("A", 4096) + `"}}` + "\n"
		_, _ = c.Write([]byte(big))
	}()

	client := agentexec.NewHerdrClient(sock)
	client.MaxResponseBytes = 512
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if _, err := client.ServerStatus(ctx); err == nil || !strings.Contains(err.Error(), "exceeds") {
		t.Fatalf("expected oversized response error, got %v", err)
	}
}

type scriptedHerdrAPI struct {
	mu        sync.Mutex
	getFn     func(call int, addr string) (agentobs.HerdrTerminalInfo, error)
	getCtxFn  func(ctx context.Context, call int, addr string) (agentobs.HerdrTerminalInfo, error) // over getFn
	readFn    func(call int, addr string) (string, error)
	killFn    func(call int, addr string) error
	runFn     func(req agentexec.RunTerminalReq) (string, error)
	runCtxFn  func(ctx context.Context, req agentexec.RunTerminalReq) (string, error) // over runFn
	getCalls  int
	readCalls int
	killCalls int
}

func (s *scriptedHerdrAPI) ServerStatus(context.Context) (agentexec.ServerStatus, error) {
	return agentexec.ServerStatus{Generation: 1, Version: "herdr-0.9.0"}, nil
}
func (s *scriptedHerdrAPI) ListTerminals(context.Context) ([]string, error) { return nil, nil }
func (s *scriptedHerdrAPI) RunTerminal(ctx context.Context, req agentexec.RunTerminalReq) (string, error) {
	if s.runCtxFn != nil {
		return s.runCtxFn(ctx, req)
	}
	if s.runFn != nil {
		return s.runFn(req)
	}
	return "a-scripted", nil
}
func (s *scriptedHerdrAPI) SendText(context.Context, string, string) error { return nil }
func (s *scriptedHerdrAPI) GetTerminal(ctx context.Context, addr string) (agentobs.HerdrTerminalInfo, error) {
	s.mu.Lock()
	s.getCalls++
	c := s.getCalls
	s.mu.Unlock()
	if s.getCtxFn != nil {
		return s.getCtxFn(ctx, c, addr)
	}
	return s.getFn(c, addr)
}
func (s *scriptedHerdrAPI) ReadTerminal(_ context.Context, addr string, _ int) (string, error) {
	s.mu.Lock()
	s.readCalls++
	c := s.readCalls
	s.mu.Unlock()
	if s.readFn != nil {
		return s.readFn(c, addr)
	}
	return "", nil
}
func (s *scriptedHerdrAPI) KillTerminal(_ context.Context, addr string) error {
	s.mu.Lock()
	s.killCalls++
	c := s.killCalls
	s.mu.Unlock()
	if s.killFn != nil {
		return s.killFn(c, addr)
	}
	return nil
}

func TestAgentExecutorBoundedLogTruncatedAndUTF8Safe(t *testing.T) {
	api := &scriptedHerdrAPI{
		getFn: func(call int, addr string) (agentobs.HerdrTerminalInfo, error) {
			if call >= 3 {
				z := 0
				return agentobs.HerdrTerminalInfo{Address: addr, Alive: false, Exit: &z, PID: 100}, nil
			}
			return agentobs.HerdrTerminalInfo{Address: addr, Alive: true, PID: 100}, nil
		},
		readFn: func(call int, _ string) (string, error) {
			// Include multi-byte UTF-8 runes and a secret that must be redacted in both logs and events.
			return fmt.Sprintf("OLD_%d SECRET_TOKEN=topsecret_%d 你好世界%s", call, call, strings.Repeat("é", 40)), nil
		},
	}

	exec, err := agentexec.New(agentexec.Config{
		WorkRoot:       t.TempDir(),
		Capacities:     map[string]int64{"agent_claude": 1},
		Engines:        map[string]string{"claude": "claude"},
		Herdr:          api,
		MaxLogBytes:    90,
		ProcessStartID: func(int) (string, bool) { return "", false }, // scripted pane, never a host PID
		PollInterval:   15 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	resDir := t.TempDir()
	grant := &proto.Grant{
		V: 1, JobID: "agent-utf8log01", LeaseEpoch: 1, NodeID: "node1", Kind: proto.JobKindAgent,
		Cost:   map[string]int64{"agent_claude": 1},
		Inputs: json.RawMessage(`{"engine":"claude","terminal":"t8"}`),
	}
	job, err := exec.Start(grant, resDir)
	if err != nil {
		t.Fatal(err)
	}
	<-job.Done()

	logBytes, err := os.ReadFile(filepath.Join(resDir, "log"))
	if err != nil {
		t.Fatal(err)
	}
	if len(logBytes) > 90 {
		t.Fatalf("log size = %d, want <= 90", len(logBytes))
	}
	if !utf8.Valid(logBytes) {
		t.Fatalf("truncated log split UTF-8 rune: %q", logBytes)
	}
	if strings.Contains(string(logBytes), "topsecret_") {
		t.Fatalf("log leaked secret: %q", logBytes)
	}
	metaBytes, _ := os.ReadFile(filepath.Join(resDir, result.MetaFile))
	var meta result.Meta
	_ = json.Unmarshal(metaBytes, &meta)
	if !meta.Truncated {
		t.Fatalf("expected meta.Truncated = true when log exceeded MaxLogBytes: %+v", meta)
	}
	if meta.StdoutBytes != meta.LogBytes || meta.StdoutBytes > meta.LogBytes {
		t.Fatalf("expected StdoutBytes (%d) == LogBytes (%d) (<= LogBytes) for upstream ResultMeta::validate", meta.StdoutBytes, meta.LogBytes)
	}
}

func TestAgentExecutorWorkDirConfinementAndCostBypassRefused(t *testing.T) {
	base := t.TempDir()
	workRoot := filepath.Join(base, "work")
	stateDir := filepath.Join(base, "state")
	casDir := filepath.Join(base, "cas")
	outsideDir := filepath.Join(base, "outside")
	for _, d := range []string{workRoot, stateDir, casDir, outsideDir} {
		_ = os.MkdirAll(d, 0o700)
	}
	if err := os.Symlink(outsideDir, filepath.Join(workRoot, "sym-escape")); err != nil {
		t.Fatal(err)
	}

	api := &scriptedHerdrAPI{
		getFn: func(_ int, addr string) (agentobs.HerdrTerminalInfo, error) {
			z := 0
			return agentobs.HerdrTerminalInfo{Address: addr, Alive: false, Exit: &z}, nil
		},
	}
	exec, err := agentexec.New(agentexec.Config{
		WorkRoot:       workRoot,
		ForbiddenRoots: []string{stateDir, casDir},
		Capacities:     map[string]int64{"agent_claude": 1, "agent_agy": 0, "agent_session": 5},
		Engines:        map[string]string{"claude": "claude"},
		Herdr:          api,
		PollInterval:   15 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}

	for _, badWD := range []string{"/etc", "../outside", "../../state", stateDir, casDir, "sym-escape/nested"} {
		g := &proto.Grant{
			V: 1, JobID: "agent-badwd001", LeaseEpoch: 1, NodeID: "node1", Kind: proto.JobKindAgent,
			Cost:   map[string]int64{"agent_claude": 1},
			Inputs: json.RawMessage(fmt.Sprintf(`{"engine":"claude","terminal":"t1","working_dir":%q}`, badWD)),
		}
		if _, err := exec.Start(g, t.TempDir()); !errors.Is(err, heartbeat.ErrRefused) {
			t.Fatalf("WorkingDir %q unexpectedly allowed: err=%v", badWD, err)
		}
	}

	// SF4: Explicit cost {"agent_session": 1} must NOT bypass degraded/zeroed engine pool agent_agy=0.
	bypassGrant := &proto.Grant{
		V: 1, JobID: "agent-bypass01", LeaseEpoch: 1, NodeID: "node1", Kind: proto.JobKindAgent,
		Cost:   map[string]int64{"agent_session": 1},
		Inputs: json.RawMessage(`{"engine":"agy","terminal":"t1"}`),
	}
	if _, err := exec.Start(bypassGrant, t.TempDir()); !errors.Is(err, heartbeat.ErrRefused) {
		t.Fatalf("expected agent_session cost bypass for zeroed agent_agy to be refused, got %v", err)
	}

	// Confined relative subdir inside workRoot succeeds.
	okGrant := &proto.Grant{
		V: 1, JobID: "agent-goodwd01", LeaseEpoch: 1, NodeID: "node1", Kind: proto.JobKindAgent,
		Cost:   map[string]int64{"agent_claude": 1},
		Inputs: json.RawMessage(`{"engine":"claude","terminal":"t1","working_dir":"sub/repo"}`),
	}
	job, err := exec.Start(okGrant, t.TempDir())
	if err != nil {
		t.Fatalf("confined relative working_dir refused: %v", err)
	}
	<-job.Done()
	if _, err := os.Stat(filepath.Join(workRoot, "sub", "repo")); err != nil {
		t.Fatalf("expected confined workdir created inside workRoot: %v", err)
	}
}

func TestAgentExecutorRefusesWorkRootContainingForbiddenAndSameFile(t *testing.T) {
	base := t.TempDir()
	stateDir := filepath.Join(base, "state")
	casDir := filepath.Join(base, "cas")
	subDir := filepath.Join(base, "sub")
	for _, d := range []string{stateDir, casDir, subDir} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}

	api := &scriptedHerdrAPI{
		getFn: func(_ int, addr string) (agentobs.HerdrTerminalInfo, error) {
			z := 0
			return agentobs.HerdrTerminalInfo{Address: addr, Alive: false, Exit: &z}, nil
		},
	}
	exec, err := agentexec.New(agentexec.Config{
		WorkRoot:       base,
		ForbiddenRoots: []string{stateDir, casDir},
		Capacities:     map[string]int64{"agent_claude": 1},
		Engines:        map[string]string{"claude": "claude"},
		Herdr:          api,
		PollInterval:   15 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}

	for _, wd := range []string{"", "state", "STATE", "sub"} {
		g := &proto.Grant{
			V: 1, JobID: "agent-parentbad1", LeaseEpoch: 1, NodeID: "node1", Kind: proto.JobKindAgent,
			Cost:   map[string]int64{"agent_claude": 1},
			Inputs: json.RawMessage(fmt.Sprintf(`{"engine":"claude","terminal":"t1","working_dir":%q}`, wd)),
		}
		if _, err := exec.Start(g, t.TempDir()); !errors.Is(err, heartbeat.ErrRefused) {
			t.Fatalf("WorkingDir %q when WorkRoot contains ForbiddenRoots unexpectedly allowed: err=%v", wd, err)
		}
	}

	// WorkRoot separated from ForbiddenRoots still blocks symlink/SameFile aliases to ForbiddenRoots.
	parent := t.TempDir()
	cleanWork := filepath.Join(parent, "work")
	forbState := filepath.Join(parent, "state")
	if err := os.MkdirAll(cleanWork, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(forbState, 0o700); err != nil {
		t.Fatal(err)
	}
	aliasDir := filepath.Join(cleanWork, "alias-state")
	if err := os.Symlink(forbState, aliasDir); err != nil {
		t.Fatal(err)
	}
	aliasExec, err := agentexec.New(agentexec.Config{
		WorkRoot:       cleanWork,
		ForbiddenRoots: []string{forbState},
		Capacities:     map[string]int64{"agent_claude": 1},
		Engines:        map[string]string{"claude": "claude"},
		Herdr:          api,
		PollInterval:   15 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, wd := range []string{"alias-state", "alias-state/nested"} {
		g := &proto.Grant{
			V: 1, JobID: "agent-aliasbad1", LeaseEpoch: 1, NodeID: "node1", Kind: proto.JobKindAgent,
			Cost:   map[string]int64{"agent_claude": 1},
			Inputs: json.RawMessage(fmt.Sprintf(`{"engine":"claude","terminal":"t1","working_dir":%q}`, wd)),
		}
		if _, err := aliasExec.Start(g, t.TempDir()); !errors.Is(err, heartbeat.ErrRefused) {
			t.Fatalf("alias WorkingDir %q unexpectedly allowed: err=%v", wd, err)
		}
	}
}

func TestAgentExecutorHerdrUnreachableFailClosedAndCancelFallbackPID(t *testing.T) {
	var (
		mu       sync.Mutex
		sigCalls []string
	)
	api := &scriptedHerdrAPI{
		getFn: func(call int, addr string) (agentobs.HerdrTerminalInfo, error) {
			if call == 1 {
				return agentobs.HerdrTerminalInfo{Address: addr, Alive: true, PID: 424242}, nil
			}
			return agentobs.HerdrTerminalInfo{}, errors.New("uds socket gone")
		},
		killFn: func(_ int, _ string) error {
			return errors.New("kill terminal unreachable")
		},
	}
	exec, err := agentexec.New(agentexec.Config{
		WorkRoot:       t.TempDir(),
		Capacities:     map[string]int64{"agent_claude": 1},
		Engines:        map[string]string{"claude": "claude"},
		Herdr:          api,
		MaxHerdrErrors: 3,
		PollInterval:   15 * time.Millisecond,
		// The agent's process is gone too: no blind tolerance applies, and
		// the process table (scanned) confirms its exit.
		ProcessAlive:     func(int) bool { return false },
		ReapJobProcesses: func(agentexec.ReapQuery) (int, error) { return 0, nil },
		ProcessStartID: func(pid int) (string, bool) {
			if pid == 424242 {
				return "test-start-424242", true
			}
			return "", false
		},
		KillProcessGroup: func(pid int, expectedStartID string, sig syscall.Signal) error {
			mu.Lock()
			sigCalls = append(sigCalls, fmt.Sprintf("%d:%s:%v", pid, expectedStartID, sig))
			mu.Unlock()
			return nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	resDir := t.TempDir()
	g := &proto.Grant{
		V: 1, JobID: "agent-failclosed1", LeaseEpoch: 1, NodeID: "node1", Kind: proto.JobKindAgent,
		Cost:   map[string]int64{"agent_claude": 1},
		Inputs: json.RawMessage(`{"engine":"claude","terminal":"t9"}`),
	}
	job, err := exec.Start(g, resDir)
	if err != nil {
		t.Fatal(err)
	}
	select {
	case <-job.Done():
	case <-time.After(5 * time.Second):
		t.Fatal("job hung instead of failing closed when spawn-hc became unreachable")
	}

	metaBytes, _ := os.ReadFile(filepath.Join(resDir, result.MetaFile))
	var meta result.Meta
	_ = json.Unmarshal(metaBytes, &meta)
	if meta.WrapperError != result.WrapSandboxFailed || meta.ExitCode != nil {
		t.Fatalf("fail-closed meta = %+v, want WrapperError=%q ExitCode=nil", meta, result.WrapSandboxFailed)
	}

	api.mu.Lock()
	kills := api.killCalls
	api.mu.Unlock()
	if kills != 3 {
		t.Fatalf("KillTerminal retry attempts = %d, want 3", kills)
	}
	mu.Lock()
	gotSigs := strings.Join(sigCalls, ",")
	mu.Unlock()
	if !strings.Contains(gotSigs, "424242:test-start-424242:terminated") || !strings.Contains(gotSigs, "424242:test-start-424242:killed") {
		t.Fatalf("expected SIGTERM+SIGKILL fallback on pid 424242 with expectedStartID, got %v", gotSigs)
	}
}

func TestAgentExecutorCancelSkipsKillProcessGroupWhenHerdrExited(t *testing.T) {
	var (
		mu       sync.Mutex
		sigCalls []string
	)
	api := &scriptedHerdrAPI{
		getFn: func(call int, addr string) (agentobs.HerdrTerminalInfo, error) {
			if call == 1 {
				return agentobs.HerdrTerminalInfo{Address: addr, Alive: true, PID: 515151}, nil
			}
			z := 0
			return agentobs.HerdrTerminalInfo{Address: addr, Alive: false, Exit: &z, PID: 515151}, nil
		},
		killFn: func(_ int, _ string) error {
			return errors.New("unexpected kill call after exit")
		},
	}
	exec, err := agentexec.New(agentexec.Config{
		WorkRoot:     t.TempDir(),
		Capacities:   map[string]int64{"agent_claude": 1},
		Engines:      map[string]string{"claude": "claude"},
		Herdr:        api,
		PollInterval: 10 * time.Millisecond,
		ProcessStartID: func(pid int) (string, bool) {
			if pid == 515151 {
				return "test-start-515151", true
			}
			return "", false
		},
		// A unit test must not read this host's process table: on a shared
		// runner a real pid 515151 (pid wrap) or a concurrent non-dumpable
		// process can leave gone() unconfirmed, and settle() then retries its
		// SIGKILL before the assertion below. Stub both seams so a confirmed
		// exit is deterministic and this test asserts only what Cancel does.
		ProcessAlive:     func(int) bool { return false },
		ReapJobProcesses: func(agentexec.ReapQuery) (int, error) { return 0, nil },
		KillProcessGroup: func(pid int, expectedStartID string, sig syscall.Signal) error {
			mu.Lock()
			sigCalls = append(sigCalls, fmt.Sprintf("%d:%s:%v", pid, expectedStartID, sig))
			mu.Unlock()
			return nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	job, err := exec.Start(&proto.Grant{
		V: 1, JobID: "agent-exitedskip1", LeaseEpoch: 1, NodeID: "node1", Kind: proto.JobKindAgent,
		Cost:   map[string]int64{"agent_claude": 1},
		Inputs: json.RawMessage(`{"engine":"claude","terminal":"t10"}`),
	}, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	select {
	case <-job.Done():
	case <-time.After(5 * time.Second):
		t.Fatal("job did not finish after Alive=false")
	}

	// Cancel after Alive=false must skip both KillTerminal and KillProcessGroup.
	canceler, ok := job.(leases.Canceler)
	if !ok {
		t.Fatal("job does not implement leases.Canceler")
	}
	canceler.Cancel("post-exit cancel")

	api.mu.Lock()
	kills := api.killCalls
	api.mu.Unlock()
	mu.Lock()
	sigs := len(sigCalls)
	mu.Unlock()
	if kills != 0 || sigs != 0 {
		t.Fatalf("expected zero KillTerminal/KillProcessGroup calls after exit, got killCalls=%d sigCalls=%v", kills, sigCalls)
	}
}
