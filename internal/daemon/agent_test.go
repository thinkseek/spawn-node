package daemon

import (
	"bufio"
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/thinkseek/spawn-node/agentexec"
	"github.com/thinkseek/spawn-node/cas"
	"github.com/thinkseek/spawn-node/enroll"
	"github.com/thinkseek/spawn-node/identity"
	"github.com/thinkseek/spawn-node/internal/fakegw"
	"github.com/thinkseek/spawn-node/internal/testrepo"
	"github.com/thinkseek/spawn-node/internal/transport"
	"github.com/thinkseek/spawn-node/proto"
)

type mockDaemonHerdr struct {
	sock string
	ln   net.Listener

	mu         sync.Mutex
	calls      []string
	runReqs    []map[string]any
	sentTexts  []string
	killed     []string
	getCount   int
	screenText string
}

func startMockDaemonHerdr(t *testing.T) *mockDaemonHerdr {
	t.Helper()
	// Keep UDS path short under /tmp (< 104-byte Darwin/Linux sun_path cap).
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
	s := &mockDaemonHerdr{
		sock:       sock,
		ln:         ln,
		screenText: "claude > completed turn cleanly\n",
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

func (s *mockDaemonHerdr) serveConn(c net.Conn) {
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
			res = []string{}
		case "terminal.run":
			s.runReqs = append(s.runReqs, req.Params)
			s.getCount = 0
			res = map[string]any{"address": "a-agent01"}
		case "terminal.send":
			if txt, ok := req.Params["text"].(string); ok {
				s.sentTexts = append(s.sentTexts, txt)
			}
			res = map[string]any{"ok": true}
		case "terminal.read":
			res = map[string]any{"text": s.screenText}
		case "terminal.get":
			s.getCount++
			alive := s.getCount <= 2
			var exitCode any
			if !alive {
				exitCode = 0
			}
			res = map[string]any{"address": "a-agent01", "alive": alive, "exit": exitCode, "pid": 4242}
		case "terminal.kill", "terminal.rm":
			if req.Method == "terminal.kill" {
				if addr, ok := req.Params["terminal"].(string); ok {
					s.killed = append(s.killed, addr)
				}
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

func newCustomAgentNode(t *testing.T, specJSON []byte, cfg *Config) *node {
	t.Helper()
	seed, _ := hex.DecodeString("202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f")
	gw := fakegw.New(ed25519.NewKeyFromSeed(seed))
	gw.AddToken(token, "mac24")
	srv := httptest.NewServer(gw)
	t.Cleanup(srv.Close)
	g, err := transport.ParseGateway(srv.URL, srv.Client())
	if err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	t.Cleanup(func() { cas.RemoveTree(root) })
	if cfg.HerdrSocket == "" {
		cfg.HerdrSocket = noHerdr(root)
	}
	st, err := identity.Open(filepath.Join(root, "state"))
	if err != nil {
		t.Fatal(err)
	}
	tok, _ := enroll.ParseToken(token)
	res, err := enroll.Enroll(context.Background(), enroll.Config{Gateway: g, Token: tok, State: st, Spec: specJSON})
	if err != nil {
		t.Fatal(err)
	}
	st.Close()
	n := &node{
		t:      t,
		gw:     gw,
		g:      g,
		root:   root,
		nodeID: res.NodeID,
		cfg:    cfg,
		host:   roomyHost(),
	}
	gw.OnSpec = func(env proto.Envelope, body []byte) fakegw.Reply {
		n.mu.Lock()
		n.specs = append(n.specs, append([]byte(nil), body...))
		n.mu.Unlock()
		return gw.Ack(proto.Ack{})
	}
	t.Cleanup(func() {
		n.stop()
		if v := gw.Violations(); len(v) != 0 {
			t.Errorf("the node sent requests the gateway refuses: %v", v)
		}
		if t.Failed() {
			n.logsMu.Lock()
			t.Logf("daemon log:\n%s", n.logs.String())
			n.logsMu.Unlock()
		}
	})
	return n
}

func startAgentNode(n *node, customize func(*Options)) *Node {
	n.t.Helper()
	st, err := identity.Open(filepath.Join(n.root, "state"))
	if err != nil {
		n.t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	n.running, n.done, n.ready = cancel, make(chan error, 1), make(chan *Node, 1)
	go func() {
		defer st.Close()
		opts := Options{
			Gateway:     n.g,
			Root:        n.root,
			State:       st,
			Config:      n.cfg,
			MinNextBeat: 20 * time.Millisecond,
			EdgeSpacing: 20 * time.Millisecond,
			FetchSleep:  func(ctx context.Context, _ time.Duration) bool { return ctx.Err() == nil },
			Logf: func(f string, a ...any) {
				n.logsMu.Lock()
				fmt.Fprintf(&n.logs, f+"\n", a...)
				n.logsMu.Unlock()
			},
			Ready: func(d *Node) { n.ready <- d },
		}
		n.hermetic(&opts)
		if customize != nil {
			customize(&opts)
		}
		n.done <- Run(ctx, opts)
	}()
	select {
	case d := <-n.ready:
		return d
	case err := <-n.done:
		n.t.Fatalf("daemon exited: %v", err)
	case <-time.After(10 * time.Second):
		n.t.Fatal("daemon not ready")
	}
	return nil
}

func makePortableEngineScript(t *testing.T, name string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(p, []byte("#!/bin/sh\necho \""+name+" 1.2.3\"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestAgentDarwinDecoupledCapacityAndEndToEndGrant(t *testing.T) {
	hc := startMockDaemonHerdr(t)
	claudeBin := makePortableEngineScript(t, "claude")
	enrolledSpec := []byte(`{"v":1,"name":"mac24","cell_id":"c0","labels":["darwin","arm64"],"resources_total":{"cores":12,"mem_mb":65536,"disk_mb":500000},"capacities_total":{"gate_sandbox":2,"agent_claude":2},"tmpfs_budget_mb":4096}`)
	cfg := &Config{
		Sandbox:      "namespace",
		HerdrSocket:  hc.sock,
		AgentEngines: map[string]string{"claude": claudeBin},
	}
	n := newCustomAgentNode(t, enrolledSpec, cfg)

	job := "agent-0123456789abcdef"
	grantBytes, err := json.Marshal(map[string]any{
		"v":           1,
		"job_id":      job,
		"lease_epoch": 1,
		"node_id":     n.nodeID,
		"kind":        proto.JobKindAgent,
		"expires_ms":  n.gw.Now() + 60_000,
		"attempt":     1,
		"timeout_s":   300,
		"cost":        map[string]int64{"agent_claude": 1},
		"inputs": map[string]any{
			"engine":         "claude",
			"terminal":       "t-mac1",
			"initial_prompt": "run check",
			"turn_timeout_s": 300,
		},
		"env":           map[string]string{"SPAWN_AGENT_MODEL": "claude-sonnet-4"},
		"requires":      map[string]string{},
		"artifact_urls": []proto.ArtifactURL{},
	})
	if err != nil {
		t.Fatal(err)
	}
	sg := n.gw.SignGrant(grantBytes)

	var (
		grantMu sync.Mutex
		granted bool
	)
	n.gw.OnBeat = func(env proto.Envelope, hb proto.Heartbeat, raw []byte) fakegw.Reply {
		n.mu.Lock()
		n.beats = append(n.beats, hb)
		n.mu.Unlock()
		a := proto.Ack{NextBeatMs: 30, LeaseTTLS: 90}
		grantMu.Lock()
		if !granted {
			granted = true
			a.Grants = []proto.SignedGrant{sg}
		}
		grantMu.Unlock()
		for _, l := range hb.Leases {
			a.Renewed = append(a.Renewed, proto.JobEpoch{JobID: l.JobID, LeaseEpoch: l.LeaseEpoch})
		}
		if len(n.gw.Results()) > 0 {
			for _, p := range hb.LeaseResultsPending {
				a.AckedResults = append(a.AckedResults, p)
			}
		}
		return n.gw.Ack(a)
	}

	startAgentNode(n, func(o *Options) {
		o.SandboxSupported = func() bool { return false }
		o.ProbeHerdr = func(_ context.Context, sock string) agentexec.HerdrProbeResult {
			return agentexec.HerdrProbeResult{OK: true, Socket: sock, Generation: 1, Version: "herdr-0.9.0"}
		}
		o.ProbeEngine = func(_ context.Context, engine, bin string) agentexec.EngineProbeResult {
			return agentexec.EngineProbeResult{Engine: engine, OK: true, Binary: bin, Version: "claude 1.2.3"}
		}
		o.AgentEventPollInterval = 20 * time.Millisecond
	})

	eventually(t, 10*time.Second, "agent result uploaded", func() bool {
		return len(n.gw.Results()) == 1
	})
	eventually(t, 5*time.Second, "agent-events batch posted", func() bool {
		for _, s := range n.gw.Seen() {
			if s.Env.Path == proto.AgentEventsPath {
				return true
			}
		}
		return false
	})

	// Check spec decoupled gate_sandbox=0 while keeping agent_claude=2 and publishing versions.
	n.mu.Lock()
	if len(n.specs) == 0 {
		n.mu.Unlock()
		t.Fatal("expected updated spec posted after startup probe")
	}
	var lastSpec struct {
		CapacitiesTotal map[string]int64  `json:"capacities_total"`
		Versions        map[string]string `json:"versions"`
	}
	if err := json.Unmarshal(n.specs[len(n.specs)-1], &lastSpec); err != nil {
		n.mu.Unlock()
		t.Fatal(err)
	}
	beatsCopy := append([]proto.Heartbeat(nil), n.beats...)
	n.mu.Unlock()

	if lastSpec.CapacitiesTotal["gate_sandbox"] != 0 {
		t.Fatalf("expected gate_sandbox=0 on non-Linux, got %d", lastSpec.CapacitiesTotal["gate_sandbox"])
	}
	if lastSpec.CapacitiesTotal["agent_claude"] != 2 {
		t.Fatalf("expected agent_claude=2, got %d", lastSpec.CapacitiesTotal["agent_claude"])
	}
	if lastSpec.Versions["spawn-hc"] != "herdr-0.9.0" || lastSpec.Versions["claude"] != "claude 1.2.3" {
		t.Fatalf("unexpected spec versions: %+v", lastSpec.Versions)
	}
	if len(beatsCopy) == 0 {
		t.Fatal("expected at least one heartbeat")
	}
	poolMap := map[string]proto.Pool{}
	for _, p := range beatsCopy[0].Capacities {
		poolMap[p.Name] = p
	}
	if poolMap["gate_sandbox"].Total != 0 || poolMap["agent_claude"].Total != 2 {
		t.Fatalf("unexpected beat pools: %+v", poolMap)
	}
	for i, hb := range beatsCopy {
		for _, bl := range hb.Leases {
			if !proto.ValidLeasePhase(bl.Phase) {
				t.Fatalf("beat[%d] emitted invalid lease phase %q (must match closed wire enum)", i, bl.Phase)
			}
		}
		if _, err := hb.Marshal(); err != nil {
			t.Fatalf("beat[%d].Marshal failed: %v", i, err)
		}
	}

	// Verify mock spawn-hc invocations.
	hc.mu.Lock()
	runCount := len(hc.runReqs)
	sent := append([]string(nil), hc.sentTexts...)
	hc.mu.Unlock()
	if runCount == 0 {
		t.Fatal("expected terminal.run on spawn-hc")
	}
	if len(sent) == 0 || !strings.Contains(sent[0], "run check") {
		t.Fatalf("expected initial_prompt delivered via terminal.send, got %v", sent)
	}

	// Verify /node/v1/agent-events signed batch.
	var foundEvents bool
	for _, seen := range n.gw.Seen() {
		if seen.Env.Path != proto.AgentEventsPath {
			continue
		}
		push, err := proto.ParseAgentEventsPush(seen.Body)
		if err != nil {
			t.Fatalf("ParseAgentEventsPush: %v", err)
		}
		if push.Terminal == "t-mac1" && len(push.Events) > 0 && push.Events[0].Kind.Name == proto.AgentEventObservedKind {
			foundEvents = true
		}
	}
	if !foundEvents {
		t.Fatal("expected valid signed POST /node/v1/agent-events for terminal t-mac1")
	}

	// Verify uploaded result meta and log.
	res := n.gw.Results()[0]
	var meta struct {
		JobID    string `json:"job_id"`
		ExitCode *int   `json:"exit_code"`
	}
	if err := json.Unmarshal(res.Meta, &meta); err != nil {
		t.Fatalf("unmarshal result meta: %v", err)
	}
	if meta.JobID != job || meta.ExitCode == nil || *meta.ExitCode != 0 {
		t.Fatalf("unexpected agent result meta: %s", res.Meta)
	}
	if len(res.Log) == 0 {
		t.Fatal("expected non-empty result log")
	}
}

func TestAgentPartialEngineDegradationZeroesOnlyFailingPool(t *testing.T) {
	claudeBin := makePortableEngineScript(t, "claude")
	enrolledSpec := []byte(`{"v":1,"name":"mac24","cell_id":"c0","labels":["darwin","arm64"],"resources_total":{"cores":12,"mem_mb":65536,"disk_mb":500000},"capacities_total":{"gate_sandbox":2,"agent_claude":2,"agent_agy":2},"tmpfs_budget_mb":4096}`)
	cfg := &Config{
		Sandbox: "namespace",
		AgentEngines: map[string]string{
			"claude": claudeBin,
			"agy":    "/nonexistent/agy",
		},
	}
	n := newCustomAgentNode(t, enrolledSpec, cfg)
	n.gw.OnBeat = func(env proto.Envelope, hb proto.Heartbeat, raw []byte) fakegw.Reply {
		n.mu.Lock()
		n.beats = append(n.beats, hb)
		n.mu.Unlock()
		return n.gw.Ack(proto.Ack{NextBeatMs: 30, LeaseTTLS: 90})
	}

	startAgentNode(n, func(o *Options) {
		o.SandboxSupported = func() bool { return false }
		o.ProbeHerdr = func(_ context.Context, _ string) agentexec.HerdrProbeResult {
			return agentexec.HerdrProbeResult{OK: true, Socket: "/tmp/hc.sock", Generation: 1, Version: "herdr-0.9.0"}
		}
		o.ProbeEngine = func(_ context.Context, engine, bin string) agentexec.EngineProbeResult {
			if engine == "agy" {
				return agentexec.EngineProbeResult{Engine: engine, OK: false, Binary: bin, Error: "not found"}
			}
			return agentexec.EngineProbeResult{Engine: engine, OK: true, Binary: bin, Version: "claude 1.2.3"}
		}
	})

	eventually(t, 5*time.Second, "updated spec posted", func() bool {
		n.mu.Lock()
		defer n.mu.Unlock()
		return len(n.specs) > 0 && len(n.beats) > 0
	})

	n.mu.Lock()
	var sp struct {
		CapacitiesTotal map[string]int64  `json:"capacities_total"`
		Versions        map[string]string `json:"versions"`
	}
	if err := json.Unmarshal(n.specs[len(n.specs)-1], &sp); err != nil {
		n.mu.Unlock()
		t.Fatal(err)
	}
	n.mu.Unlock()

	if sp.CapacitiesTotal["gate_sandbox"] != 0 {
		t.Fatalf("expected gate_sandbox=0, got %d", sp.CapacitiesTotal["gate_sandbox"])
	}
	if sp.CapacitiesTotal["agent_claude"] != 2 {
		t.Fatalf("expected agent_claude preserved at 2, got %d", sp.CapacitiesTotal["agent_claude"])
	}
	if sp.CapacitiesTotal["agent_agy"] != 0 {
		t.Fatalf("expected agent_agy zeroed to 0, got %d", sp.CapacitiesTotal["agent_agy"])
	}
	if sp.Versions["claude"] != "claude 1.2.3" {
		t.Fatalf("expected versions[claude], got %+v", sp.Versions)
	}
	if _, hasAgy := sp.Versions["agy"]; hasAgy {
		t.Fatalf("did not expect failing engine agy in versions: %+v", sp.Versions)
	}
}

func TestAgentLoopbackTransportIsolationAndWarmBases(t *testing.T) {
	claudeBin := makePortableEngineScript(t, "claude")
	enrolledSpec := []byte(`{"v":1,"name":"mac24","cell_id":"c0","labels":["darwin","arm64"],"resources_total":{"cores":12,"mem_mb":65536,"disk_mb":500000},"capacities_total":{"gate_sandbox":2,"agent_claude":2},"tmpfs_budget_mb":4096}`)
	cfg := &Config{
		Sandbox:      "namespace",
		AgentEngines: map[string]string{"claude": claudeBin},
	}
	n := newCustomAgentNode(t, enrolledSpec, cfg)

	// Force a 1-connection HTTP/1.1 transport on n.g before starting the daemon.
	// Fetcher gets a cloned transport with its own 1-connection pool so holding an
	// artifact GET open cannot starve heartbeat POSTs on n.g.
	tr := n.g.Client.Transport.(*http.Transport).Clone()
	tr.MaxConnsPerHost = 1
	tr.ForceAttemptHTTP2 = false
	n.g.Client = &http.Client{Transport: tr}

	repo, err := testrepo.Make(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	bb, err := repo.Baseline(filepath.Join(t.TempDir(), "base.bundle"))
	if err != nil {
		t.Fatal(err)
	}
	dig := cas.SHA256Of(bb).String()
	n.gw.PutArtifact(dig, bb)
	artURL := proto.ArtifactURL{Role: "baseline_bundle", Digest: dig, Size: int64(len(bb)), URL: "/node/v1/artifacts/" + dig}

	artStarted := make(chan struct{})
	artRelease := make(chan struct{})
	var onceStart, onceRelease sync.Once
	releaseArt := func() { onceRelease.Do(func() { close(artRelease) }) }
	t.Cleanup(releaseArt)

	n.gw.ServeArtifact = func(_ http.ResponseWriter, r *http.Request, digest string) bool {
		if digest == dig {
			onceStart.Do(func() { close(artStarted) })
			select {
			case <-artRelease:
			case <-r.Context().Done():
			}
		}
		return false
	}
	n.gw.OnBeat = func(env proto.Envelope, hb proto.Heartbeat, raw []byte) fakegw.Reply {
		n.mu.Lock()
		n.beats = append(n.beats, hb)
		n.mu.Unlock()
		return n.gw.Ack(proto.Ack{NextBeatMs: 30, LeaseTTLS: 90})
	}

	d := startAgentNode(n, func(o *Options) {
		o.SandboxSupported = func() bool { return false }
		o.ProbeHerdr = func(_ context.Context, _ string) agentexec.HerdrProbeResult {
			return agentexec.HerdrProbeResult{OK: true, Socket: filepath.Join(n.root, "hc.sock"), Generation: 1, Version: "herdr-0.9.0"}
		}
		o.ProbeEngine = func(_ context.Context, engine, bin string) agentexec.EngineProbeResult {
			return agentexec.EngineProbeResult{Engine: engine, OK: true, Binary: bin, Version: "claude 1.2.3"}
		}
	})

	if d.Fetcher.Gateway == n.g || d.Fetcher.Gateway.Client == n.g.Client || d.Fetcher.Gateway.Client.Transport == n.g.Client.Transport {
		t.Fatal("expected Fetcher gateway, client, and transport to be isolated from heartbeat gateway")
	}

	type holdRes struct {
		rel func()
		err error
	}
	holdCh := make(chan holdRes, 1)
	go func() {
		_, rel, err := d.Executor.HoldBase(context.Background(), "agent-net-1", "spawn-b7fb2686353ed291", repo.Base, []proto.ArtifactURL{artURL})
		holdCh <- holdRes{rel: rel, err: err}
	}()

	select {
	case <-artStarted:
	case res := <-holdCh:
		t.Fatalf("HoldBase finished before blocked artifact served: err=%v", res.err)
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for artifact fetch to block")
	}

	n.mu.Lock()
	beatsBefore := len(n.beats)
	n.mu.Unlock()

	eventually(t, 5*time.Second, "heartbeats stay healthy during blocked artifact fetch", func() bool {
		n.mu.Lock()
		defer n.mu.Unlock()
		return len(n.beats) >= beatsBefore+3
	})

	releaseArt()
	var res holdRes
	select {
	case res = <-holdCh:
	case <-time.After(5 * time.Second):
		t.Fatal("HoldBase did not finish after artifact unblocked")
	}
	if res.err != nil {
		t.Fatalf("HoldBase failed: %v", res.err)
	}
	defer res.rel()

	eventually(t, 5*time.Second, "warm_bases advertised in subsequent heartbeat", func() bool {
		n.mu.Lock()
		defer n.mu.Unlock()
		if len(n.beats) == 0 {
			return false
		}
		last := n.beats[len(n.beats)-1]
		if !slices.Contains(last.WarmBases, repo.Base) {
			return false
		}
		return proto.ValidateHeartbeat(last) == nil
	})
}
