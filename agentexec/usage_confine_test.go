package agentexec_test

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"io"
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
	"github.com/thinkseek/spawn-node/agentobs"
	"github.com/thinkseek/spawn-node/heartbeat"
	"github.com/thinkseek/spawn-node/internal/transport"
	"github.com/thinkseek/spawn-node/proto"
)

// eventsGateway is a signed POST /node/v1/agent-events endpoint that
// keeps every body it accepted.
type eventsGateway struct {
	signer *fakeSigner
	pusher *agentobs.Pusher

	mu     sync.Mutex
	bodies [][]byte
}

func startEventsGateway(t *testing.T) *eventsGateway {
	t.Helper()
	_, primPriv, _ := ed25519.GenerateKey(rand.Reader)
	primPub := primPriv.Public().(ed25519.PublicKey)
	_, nodePriv, _ := ed25519.GenerateKey(rand.Reader)
	g := &eventsGateway{signer: &fakeSigner{priv: nodePriv, nodeID: proto.KeyID(nodePriv.Public().(ed25519.PublicKey)), bootID: strings.Repeat("b", 32)}}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		push, err := proto.ParseAgentEventsPush(b)
		if err != nil {
			t.Errorf("gateway: %v", err)
			w.WriteHeader(400)
			return
		}
		g.mu.Lock()
		g.bodies = append(g.bodies, b)
		g.mu.Unlock()
		nowMs := uint64(time.Now().UnixMilli())
		seq, _ := proto.ParseDecimal(r.Header.Get(proto.HeaderNodeSeq))
		env := proto.Envelope{NodeID: g.signer.nodeID, BootID: g.signer.bootID, Seq: seq}
		ans, _ := json.Marshal(proto.AgentEventsAnswer{V: 1, ServerTimeMs: nowMs, TerminalAddress: "n252/" + push.Terminal,
			Received: uint64(len(push.Events)), Inserted: uint64(len(push.Events))})
		hdr, _ := proto.SignResponse(primPriv, env, 200, nowMs, ans)
		for k, vals := range hdr {
			w.Header()[k] = vals
		}
		w.WriteHeader(200)
		_, _ = w.Write(ans)
	}))
	t.Cleanup(srv.Close)
	gw, err := transport.ParseGateway(srv.URL, srv.Client())
	if err != nil {
		t.Fatal(err)
	}
	g.pusher, err = agentobs.NewPusher(agentobs.PusherConfig{Gateway: gw, Signer: g.signer, Primary: primPub, CellID: "c0"})
	if err != nil {
		t.Fatal(err)
	}
	return g
}

// usage reads every accepted push as spawn-core's `agent::usage_of` does.
func (g *eventsGateway) usage(t *testing.T) ([]proto.ModelUsageAt, []string) {
	t.Helper()
	g.mu.Lock()
	defer g.mu.Unlock()
	var all []proto.ModelUsageAt
	var keys []string
	for _, b := range g.bodies {
		push, err := proto.ParseAgentEventsPush(b)
		if err != nil {
			t.Fatal(err)
		}
		u, err := proto.UsageOf(push)
		if err != nil {
			t.Fatalf("usage_of refuses the node's push: %v\n%s", err, b)
		}
		all = append(all, u...)
		for _, e := range push.Events {
			if e.Kind.Detail.EventKind == proto.ModelUsageEventKind {
				keys = append(keys, e.SourceEventID)
				if e.Kind.Detail.Fidelity != agentobs.UsageFidelity || !slices.Equal(e.Kind.Detail.Origins, []string{agentobs.UsageOrigin}) ||
					e.Kind.Detail.Engine == nil || *e.Kind.Detail.Engine != "claude" || e.Kind.Detail.TerminalAddress != push.Terminal {
					t.Fatalf("model_usage entry %+v", e.Kind.Detail)
				}
			}
		}
	}
	return all, keys
}

func claudeLine(typ, msgID string, out uint64, ts string) string {
	if typ == "user" {
		return `{"type":"user","sessionId":"nat-7","message":{"role":"user","content":[{"type":"tool_result","content":"ok"}]},"timestamp":"` + ts + `"}`
	}
	b, _ := json.Marshal(map[string]any{
		"type": "assistant", "sessionId": "nat-7", "timestamp": ts, "requestId": "req_" + msgID,
		"message": map[string]any{"id": msgID, "model": "claude-opus-5-5", "role": "assistant",
			"content": []any{map[string]any{"type": "text", "text": "…"}},
			"usage":   map[string]any{"input_tokens": 10, "output_tokens": out, "cache_creation_input_tokens": 100, "cache_read_input_tokens": 1000}},
	})
	return string(b)
}

// A run tails the engine's real transcript JSONL while it runs and pushes
// one model_usage entry per assistant message: deduplicated across polls,
// content blocks, partial lines and files, none from the history it
// resumed, and every one read back by usage_of.
func TestAgentRunPushesDeduplicatedModelUsageFromItsTranscript(t *testing.T) {
	gw := startEventsGateway(t)
	home, workRoot := t.TempDir(), t.TempDir()
	realRoot, _ := filepath.EvalSymlinks(workRoot)
	proj := filepath.Join(home, ".claude", "projects", agentobs.ClaudeProjectSlug(filepath.Join(realRoot, "agent-usage01.1")))
	sess := filepath.Join(proj, "nat-7.jsonl")
	write := func(path, text string) {
		_ = os.MkdirAll(filepath.Dir(path), 0o700)
		f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
		if err != nil {
			t.Error(err)
			return
		}
		_, _ = f.WriteString(text)
		_ = f.Close()
	}
	// The session it resumes: reported by the run that wrote it.
	write(sess, claudeLine("assistant", "msg_history", 50, "2025-11-29T07:00:00Z")+"\n")

	msg3 := claudeLine("assistant", "msg_03", 7, "2025-11-29T07:06:50Z")
	api := &scriptedHerdrAPI{
		runFn: func(req agentexec.RunTerminalReq) (string, error) {
			// The engine starts and writes its first message, block by block.
			write(sess, claudeLine("assistant", "msg_01", 3, "2025-11-29T07:06:40Z")+"\n"+
				claudeLine("assistant", "msg_01", 340, "2025-11-29T07:06:40Z")+"\n")
			return "a-usage", nil
		},
		getFn: func(call int, addr string) (agentobs.HerdrTerminalInfo, error) {
			switch call {
			case 2:
				write(sess, claudeLine("user", "", 0, "2025-11-29T07:06:45Z")+"\n"+
					claudeLine("assistant", "msg_02", 9, "2025-11-29T07:06:46Z")+"\n"+msg3[:25])
			case 3:
				write(sess, msg3[25:]+"\n")
				// A subagent transcript repeating a counted message.
				write(filepath.Join(proj, "nat-7", "subagents", "agent-1.jsonl"),
					claudeLine("assistant", "msg_01", 340, "2025-11-29T07:06:40Z")+"\n")
			}
			if call >= 5 {
				z := 0
				return agentobs.HerdrTerminalInfo{Address: addr, Alive: false, Exit: &z, PID: 100}, nil
			}
			return agentobs.HerdrTerminalInfo{Address: addr, Alive: true, PID: 100}, nil
		},
	}
	exec, err := agentexec.New(agentexec.Config{
		Confinement:  agentexec.Unconfined{},
		WorkRoot:     workRoot,
		Home:         home,
		BootID:       gw.signer.bootID,
		Capacities:   map[string]int64{"agent_claude": 1},
		Engines:      map[string]string{"claude": "claude"},
		Herdr:        api,
		Pusher:       gw.pusher,
		PollInterval: 15 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	job, err := exec.Start(&proto.Grant{
		V: 1, JobID: "agent-usage01", LeaseEpoch: 1, NodeID: gw.signer.nodeID, Kind: proto.JobKindAgent,
		Cost: map[string]int64{"agent_claude": 1}, Inputs: json.RawMessage(`{"engine":"claude","terminal":"t7"}`),
	}, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	select {
	case <-job.Done():
	case <-time.After(10 * time.Second):
		t.Fatal("job did not finish")
	}

	got, keys := gw.usage(t)
	want := []proto.ModelUsageAt{
		{ModelUsage: proto.ModelUsage{MessageID: "msg_01", Model: "claude-opus-5-5", InputTokens: 10, OutputTokens: 340, CacheWriteTokens: 100, CacheReadTokens: 1000}, AtMs: 1764400000000},
		{ModelUsage: proto.ModelUsage{MessageID: "msg_02", Model: "claude-opus-5-5", InputTokens: 10, OutputTokens: 9, CacheWriteTokens: 100, CacheReadTokens: 1000}, AtMs: 1764400006000},
		{ModelUsage: proto.ModelUsage{MessageID: "msg_03", Model: "claude-opus-5-5", InputTokens: 10, OutputTokens: 7, CacheWriteTokens: 100, CacheReadTokens: 1000}, AtMs: 1764400010000},
	}
	if !slices.Equal(got, want) {
		t.Fatalf("pushed usage\n got %+v\nwant %+v", got, want)
	}
	for i, k := range keys {
		if k != agentobs.UsageSourceEventID("claude", want[i].MessageID) {
			t.Fatalf("source_event_id[%d] = %q", i, k)
		}
	}
}

func TestAgentExecutorNeedsAConfinement(t *testing.T) {
	if _, err := agentexec.New(agentexec.Config{}); err == nil {
		t.Fatal("New without a confinement: want an error, never an implicit unconfined default")
	}
}

func agentGrant(jobID string) *proto.Grant {
	return &proto.Grant{
		V: 1, JobID: jobID, LeaseEpoch: 1, NodeID: "node1", Kind: proto.JobKindAgent,
		Cost: map[string]int64{"agent_claude": 1}, Inputs: json.RawMessage(`{"engine":"claude","terminal":"t1","model":"opus"}`),
	}
}

// Fail closed: a node that promised bwrap and cannot run it refuses the
// grant before spawn-hc starts anything, and holds no slot for it.
func TestBwrapNodeRefusesWhatItCannotConfine(t *testing.T) {
	var runs int
	var mu sync.Mutex
	api := &scriptedHerdrAPI{runFn: func(agentexec.RunTerminalReq) (string, error) {
		mu.Lock()
		runs++
		mu.Unlock()
		return "a-x", nil
	}}
	workRoot := t.TempDir()
	for _, tc := range []struct {
		name string
		c    agentexec.Bwrap
		want error
	}{
		{"no bwrap", agentexec.Bwrap{Bin: filepath.Join(t.TempDir(), "bwrap")}, agentexec.ErrNoBwrap},
		{"bwrap not executable", agentexec.Bwrap{Bin: makeNonExec(t)}, agentexec.ErrNoBwrap},
		{"mask over the work dir", agentexec.Bwrap{Bin: makeFakeEngineBin(t, "bwrap", "exit 0"), Hide: []string{workRoot}}, nil},
	} {
		exec, err := agentexec.New(agentexec.Config{
			Confinement: tc.c, WorkRoot: workRoot, Capacities: map[string]int64{"agent_claude": 1},
			Engines: map[string]string{"claude": "claude"}, Herdr: api,
		})
		if err != nil {
			t.Fatal(err)
		}
		for i := 0; i < 2; i++ { // the refusal frees its slot: the second is refused the same way
			_, err := exec.Start(agentGrant("agent-refuse"), t.TempDir())
			if !errors.Is(err, heartbeat.ErrRefused) || (tc.want != nil && !errors.Is(err, tc.want)) || strings.Contains(err.Error(), "no free slot") {
				t.Fatalf("%s: Start #%d = %v, want a refusal (%v)", tc.name, i, err, tc.want)
			}
		}
	}
	if runs != 0 {
		t.Fatalf("spawn-hc started %d engine(s) a bwrap node could not confine", runs)
	}
}

func makeNonExec(t *testing.T) string {
	p := filepath.Join(t.TempDir(), "bwrap")
	if err := os.WriteFile(p, []byte("#!/bin/sh\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

func indexSeq(argv []string, seq ...string) int {
	for i := 0; i+len(seq) <= len(argv); i++ {
		if slices.Equal(argv[i:i+len(seq)], seq) {
			return i
		}
	}
	return -1
}

// What spawn-hc is asked to start on a bwrap node: bwrap, with $HOME and
// /tmp emptied, the engine's state and the work dir bound back, the node's
// state, CAS and secret files masked after every bind, then the engine.
func TestBwrapNodeStartsTheEngineInsideBwrap(t *testing.T) {
	base, _ := filepath.EvalSymlinks(t.TempDir())
	home := filepath.Join(base, "home")
	state := filepath.Join(home, ".spawn-node", "state")
	cas := filepath.Join(base, "cas")
	secret := filepath.Join(base, "pg.pass")
	workRoot := filepath.Join(base, "work")
	for _, d := range []string{state, cas, workRoot} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	_ = os.WriteFile(filepath.Join(state, "node.key"), []byte("SECRET"), 0o600)
	_ = os.WriteFile(secret, []byte("pw"), 0o600)
	bwrap := makeFakeEngineBin(t, "bwrap", "exit 0")
	claude := makeFakeEngineBin(t, "claude", "exit 0")

	var req agentexec.RunTerminalReq
	api := &scriptedHerdrAPI{
		runFn: func(r agentexec.RunTerminalReq) (string, error) { req = r; return "a-x", nil },
		getFn: func(_ int, addr string) (agentobs.HerdrTerminalInfo, error) {
			z := 0
			return agentobs.HerdrTerminalInfo{Address: addr, Alive: false, Exit: &z}, nil
		},
	}
	exec, err := agentexec.New(agentexec.Config{
		Confinement:    agentexec.Bwrap{Bin: bwrap, Hide: []string{state, cas, secret, filepath.Join(base, "absent")}},
		ForbiddenRoots: []string{state, cas},
		WorkRoot:       workRoot, Home: home,
		Capacities: map[string]int64{"agent_claude": 1},
		Engines:    map[string]string{"claude": claude}, Herdr: api,
	})
	if err != nil {
		t.Fatal(err)
	}
	job, err := exec.Start(agentGrant("agent-bwrap01"), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	<-job.Done()

	a := req.Argv
	if len(a) == 0 || a[0] != bwrap {
		t.Fatalf("argv %q does not start with bwrap", a)
	}
	sep := slices.Index(a, "--")
	if sep < 0 || !slices.Equal(a[sep+1:], []string{claude, "--model", "opus"}) {
		t.Fatalf("engine argv after --: %q", a)
	}
	work := req.Cwd
	at := func(seq ...string) int {
		i := indexSeq(a[:sep], seq...)
		if i < 0 {
			t.Fatalf("argv lacks %q: %q", seq, a)
		}
		return i
	}
	at("--unshare-pid")
	at("--die-with-parent")
	root := at("--ro-bind", "/", "/")
	tmp := at("--tmpfs", "/tmp")
	h := at("--tmpfs", home)
	cl := at("--bind-try", filepath.Join(home, ".claude"), filepath.Join(home, ".claude"))
	w := at("--bind", work, work)
	m1 := at("--tmpfs", state, "--remount-ro", state)
	m2 := at("--tmpfs", cas, "--remount-ro", cas)
	m3 := at("--ro-bind", os.DevNull, secret)
	at("--chdir", work)
	if !(root < tmp && tmp < h && h < cl && cl < w && w < m1 && w < m2 && w < m3) {
		t.Fatalf("mount order lets a bind uncover a mask: %q", a)
	}
	if slices.Contains(a, filepath.Join(base, "absent")) {
		t.Fatalf("a path absent on the host is mounted: %q", a)
	}
	if slices.Contains(a, "--unshare-net") {
		t.Fatalf("the engine needs its model API: %q", a)
	}
	if req.Env["HOME"] != home {
		t.Fatalf("engine HOME = %q", req.Env["HOME"])
	}
}
