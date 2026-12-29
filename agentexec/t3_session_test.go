package agentexec

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type srvConn struct {
	net.Conn
	wc *t3WSConn
	mu sync.Mutex
}

func (c *srvConn) send(op byte, pl []byte) {
	c.mu.Lock()
	defer c.mu.Unlock()
	_, _ = c.Conn.Write([]byte{0x80 | op, 126, byte(len(pl) >> 8), byte(len(pl))})
	_, _ = c.Conn.Write(pl)
}
func (c *srvConn) chunk(id any, vals ...any) {
	b, _ := json.Marshal(map[string]any{"_tag": "Chunk", "requestId": id, "values": vals})
	c.send(1, b)
}

type pipeWS struct {
	mu            sync.Mutex
	pings         int
	replyPong     bool
	shell, thread []map[string]any
	onText        func(*srvConn, map[string]any)
	onAck         func(*srvConn)
	clients       []*srvConn
}

func newPipeWS(t *testing.T) *pipeWS {
	p := &pipeWS{}
	t.Cleanup(func() {
		p.mu.Lock()
		for _, c := range p.clients {
			_ = c.Close()
		}
		p.mu.Unlock()
	})
	return p
}
func (p *pipeWS) dial(_ context.Context, _, _ string) (*t3WSConn, error) {
	c1, c2 := net.Pipe()
	sc := &srvConn{Conn: c2, wc: &t3WSConn{conn: c2, br: bufio.NewReader(c2)}}
	p.mu.Lock()
	p.clients = append(p.clients, sc)
	p.mu.Unlock()
	go p.serve(sc)
	return &t3WSConn{conn: c1, br: bufio.NewReader(c1)}, nil
}
func (p *pipeWS) serve(c *srvConn) {
	for {
		op, pl, err := c.wc.ReadMessage()
		if err != nil {
			return
		}
		if op == 9 {
			p.mu.Lock()
			p.pings++
			pong := p.replyPong
			p.mu.Unlock()
			if pong {
				c.send(0xA, []byte("pong"))
			}
			continue
		}
		var rpc map[string]any
		if op != 1 || json.Unmarshal(pl, &rpc) != nil {
			continue
		}
		p.mu.Lock()
		if rpc["_tag"] == "Ack" {
			cb := p.onAck
			p.mu.Unlock()
			if cb != nil {
				cb(c)
			}
			continue
		}
		if rpc["_tag"] == "Request" {
			switch rpc["tag"] {
			case "orchestration.subscribeShell":
				p.shell = append(p.shell, rpc["payload"].(map[string]any))
			case "orchestration.subscribeThread":
				p.thread = append(p.thread, rpc["payload"].(map[string]any))
			}
			cb := p.onText
			p.mu.Unlock()
			if cb != nil {
				cb(c, rpc)
			}
			continue
		}
		p.mu.Unlock()
	}
}
func errOK(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}
func check(t *testing.T, ok bool, f string, a ...any) {
	t.Helper()
	if !ok {
		t.Fatalf(f, a...)
	}
}
func writeRuntime(t *testing.T, home string, port, pid int, origin, startedAt string) {
	_ = os.MkdirAll(filepath.Join(home, "userdata"), 0o700)
	rt, _ := json.Marshal(map[string]any{"version": 1, "pid": pid, "port": port, "origin": origin, "startedAt": startedAt})
	errOK(t, os.WriteFile(filepath.Join(home, "userdata", "server-runtime.json"), rt, 0o600))
}
func pipeHome(t *testing.T) string {
	h := t.TempDir()
	writeRuntime(t, h, 1234, os.Getpid(), "http://127.0.0.1:1234", "")
	return h
}
func testClient(t *testing.T, home string, p *pipeWS, token func() string) (*t3WSClient, *atomic.Int32) {
	var issues atomic.Int32
	be := NewObserveBackendWithOptions(ObserveOptions{DisableHostScan: true, ResolveT3Binary: func(string) string { return "/fake/t3" }, RunT3Command: func(_ context.Context, _ string, args []string, _ string) ([]byte, error) {
		if len(args) >= 3 && args[0] == "auth" && args[2] == "issue" {
			issues.Add(1)
			if token != nil {
				return []byte(token()), nil
			}
			return []byte("test-token"), nil
		}
		return nil, fmt.Errorf("unexpected cli %v", args)
	}})
	c := be.t3WSClientFor(home, "/fake/t3")
	if p != nil {
		c.dialT3 = p.dial
	}
	t.Cleanup(c.Close)
	return c, &issues
}
func saveGlobals(t *testing.T) {
	ping, dl, base, max, stable := t3WSPingInterval, t3WSReadDeadline, t3WSReconnectBase, t3WSReconnectMax, t3WSStableResetAfter
	jit, rnd, proc, uid := t3WSJitterFn, t3RandFloatFn, t3ProcStartTimeFn, t3FileOwnerUIDFn
	t.Cleanup(func() {
		t3WSPingInterval, t3WSReadDeadline, t3WSReconnectBase, t3WSReconnectMax, t3WSStableResetAfter = ping, dl, base, max, stable
		t3WSJitterFn, t3RandFloatFn, t3ProcStartTimeFn, t3FileOwnerUIDFn = jit, rnd, proc, uid
	})
}
func waitFor(t *testing.T, cond func() bool, msg string) {
	for i := 0; i < 600; i++ {
		if cond() {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal(msg)
}
func TestT3ShellResumeSnapshotRequiredProjectsAndAckAfterApply(t *testing.T) {
	saveGlobals(t)
	t3WSReconnectBase, t3WSReconnectMax = 15*time.Millisecond, 30*time.Millisecond
	p := newPipeWS(t)
	client, _ := testClient(t, pipeHome(t), p, nil)
	var applied, resync atomic.Bool
	var first *srvConn
	p.onText = func(c *srvConn, rpc map[string]any) {
		if rpc["tag"] != "orchestration.subscribeShell" {
			return
		}
		id := rpc["id"]
		p.mu.Lock()
		n := len(p.shell)
		if n == 1 {
			first = c
		}
		p.mu.Unlock()
		switch n {
		case 1:
			c.chunk(id, map[string]any{"kind": "snapshot", "snapshot": map[string]any{"snapshotSequence": 7, "projects": []any{map[string]any{"id": "p1", "title": "p1"}}, "threads": []any{map[string]any{"id": "th1", "title": "th1", "status": "running"}}}}, map[string]any{"kind": "thread.patched", "sequence": 8, "threadId": "th1", "patch": map[string]any{"title": "T2"}})
		case 2:
			check(t, rpc["payload"].(map[string]any)["afterSequence"] == float64(8), "resume seq missing")
			resync.Store(true)
			c.chunk(id, map[string]any{"kind": "snapshot-required"})
		default:
			_, has := rpc["payload"].(map[string]any)["afterSequence"]
			check(t, !has, "heal kept afterSequence")
			c.chunk(id, map[string]any{"kind": "snapshot", "snapshot": map[string]any{"snapshotSequence": 20, "projects": []any{map[string]any{"id": "p2", "title": "p2"}}, "threads": []any{map[string]any{"id": "th2", "title": "th2", "status": "running"}}}})
		}
	}
	p.onAck = func(c *srvConn) {
		if th, ok := client.cachedThread("th1"); c == first && !resync.Load() && ok && th.Title == "T2" {
			applied.Store(true)
			_ = c.Close()
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	_, _, err := client.ensureConnected(ctx)
	errOK(t, err)
	waitFor(t, func() bool {
		p.mu.Lock()
		n := len(p.shell)
		p.mu.Unlock()
		client.mu.Lock()
		_, p1 := client.shellProjects["p1"]
		_, p2 := client.shellProjects["p2"]
		seq, known := client.shellSeq, client.shellSeqKnown
		client.mu.Unlock()
		return n >= 3 && applied.Load() && p1 && p2 && seq == 20 && known
	}, "shell resume/heal failed")
	p.mu.Lock()
	reqs := append([]map[string]any(nil), p.shell...)
	p.mu.Unlock()
	check(t, reqs[0]["afterSequence"] == nil && reqs[0]["acceptShellDeltas"] == true && reqs[1]["afterSequence"] == float64(8) && reqs[2]["afterSequence"] == nil, "wire = %+v", reqs)
}
func TestT3ThreadSubscribeDeltasGapBackpressureAndResync(t *testing.T) {
	saveGlobals(t)
	p := newPipeWS(t)
	client, _ := testClient(t, pipeHome(t), p, nil)
	client.maxSubItems = 2
	var ackOK atomic.Bool
	var sub *srvConn
	var subID any
	calls := 0
	proj := func(t, s string) map[string]any {
		return map[string]any{"thread": map[string]any{"id": "th-1", "title": t, "status": "running"}, "messages": []any{map[string]any{"id": "m1", "role": "assistant", "text": s}}}
	}
	p.onText = func(c *srvConn, rpc map[string]any) {
		id := rpc["id"]
		if rpc["tag"] == "orchestration.getThreadProjection" {
			p.mu.Lock()
			calls++
			p.mu.Unlock()
			b, _ := json.Marshal(map[string]any{"_tag": "Exit", "requestId": id, "exit": map[string]any{"_tag": "Success", "value": proj("Resynced", "Resynced")}})
			c.send(1, b)
			return
		}
		if rpc["tag"] != "orchestration.subscribeThread" {
			return
		}
		p.mu.Lock()
		sub, subID = c, id
		n := len(p.thread)
		p.mu.Unlock()
		switch n {
		case 1:
			c.chunk(id, map[string]any{"kind": "snapshot", "snapshotSequence": 10, "projection": proj("Hot", "Hel")}, map[string]any{"kind": "text-delta", "sequence": 11, "target": "message", "id": "m1", "offset": 3, "chunk": "lo", "done": true})
		case 2:
			c.chunk(id, map[string]any{"kind": "snapshot", "snapshotSequence": 20, "projection": proj("Reset", "Reset")})
			go func() {
				time.Sleep(15 * time.Millisecond)
				c.chunk(id, map[string]any{"kind": "event", "sequence": 22, "event": map[string]any{"type": "message.updated", "payload": map[string]any{"id": "m2", "role": "assistant", "text": "gap"}}})
			}()
		}
	}
	p.onAck = func(_ *srvConn) {
		if r, ok := client.HotThreadProjection("th-1"); ok && len(r.Messages) == 1 && r.Messages[0].Text == "Hello" {
			ackOK.Store(true)
			p.mu.Lock()
			c, id := sub, subID
			p.mu.Unlock()
			go c.chunk(id, map[string]any{"kind": "event", "sequence": 13, "event": map[string]any{"type": "message.updated", "payload": map[string]any{"id": "m2", "role": "assistant", "text": "gap"}}})
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	errOK(t, client.EnsureThreadSubscription(ctx, "th-1"))
	waitFor(t, func() bool {
		r, ok := client.HotThreadProjection("th-1")
		p.mu.Lock()
		defer p.mu.Unlock()
		if len(p.thread) == 0 {
			return false
		}
		req := p.thread[0]
		return ackOK.Load() && ok && len(r.Messages) == 1 && r.Messages[0].Text == "Resynced" && len(p.thread) >= 3 && calls >= 2 && req["acceptTextDeltas"] == true && req["threadId"] == "th-1"
	}, "gap/backpressure resync failed")
}
func TestT3WriterPriorityCoalescingAndBackpressure(t *testing.T) {
	p1, p2 := net.Pipe()
	defer p2.Close()
	w := newT3WSWriter(&t3WSConn{conn: p1, br: bufio.NewReader(p1)}, 1, 4)
	w.Start()
	defer w.Stop()
	errOK(t, w.EnqueueControl(9, []byte("a")))
	waitFor(t, func() bool { return len(w.ctrlCh) == 0 }, "writer blocked")
	_ = w.EnqueueAck("r1")
	_ = w.EnqueueAck("r1")
	_ = w.EnqueueAck("r2")
	w.ackMu.Lock()
	n := len(w.ackSet)
	w.ackMu.Unlock()
	check(t, n == 2 && w.EnqueueControl(9, []byte("b")) == nil && w.EnqueueControl(9, []byte("c")) != nil, "coalesce=%d bound failed", n)
	rd := &t3WSConn{conn: p2, br: bufio.NewReader(p2)}
	for _, want := range []string{"a", "b"} {
		op, pay, err := rd.ReadMessage()
		check(t, err == nil && op == 9 && string(pay) == want, "frame %x %q %v", op, pay, err)
	}
	acks := ""
	for i := 0; i < 2; i++ {
		_, pay, err := rd.ReadMessage()
		check(t, err == nil, "ack %v", err)
		acks += string(pay)
	}
	check(t, strings.Contains(acks, `"r1"`) && strings.Contains(acks, `"r2"`), "acks=%s", acks)
}
func TestT3KeepaliveTimeoutReconnectAndBackoff(t *testing.T) {
	saveGlobals(t)
	t3WSReconnectBase, t3WSReconnectMax = 15*time.Millisecond, 40*time.Millisecond
	p := newPipeWS(t)
	p.onText = func(c *srvConn, rpc map[string]any) {
		if rpc["tag"] == "orchestration.subscribeShell" {
			c.chunk(rpc["id"], map[string]any{"kind": "snapshot", "snapshot": map[string]any{"snapshotSequence": 1, "threads": []any{}}})
		}
	}
	client, _ := testClient(t, pipeHome(t), p, nil)
	client.pingInterval, client.readDeadline = 12*time.Millisecond, 45*time.Millisecond
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	_, _, err := client.ensureConnected(ctx)
	errOK(t, err)
	waitFor(t, func() bool {
		p.mu.Lock()
		defer p.mu.Unlock()
		return len(p.clients) >= 2 && p.pings >= 1
	}, "pong timeout did not reconnect")
	p.replyPong = true
	time.Sleep(120 * time.Millisecond)
	p.mu.Lock()
	conns, pings := len(p.clients), p.pings
	p.mu.Unlock()
	check(t, pings >= 4 && conns <= 2, "keepalive conns=%d pings=%d", conns, pings)
	t3WSReconnectBase, t3WSReconnectMax, t3RandFloatFn = 500*time.Millisecond, 30*time.Second, func() float64 { return 0 }
	for a, want := range map[int]time.Duration{1: 400 * time.Millisecond, 2: 800 * time.Millisecond, 5: 6400 * time.Millisecond, 20: 24 * time.Second} {
		check(t, t3BackoffDelay(a) == want, "backoff(%d)=%v want %v", a, t3BackoffDelay(a), want)
	}
	t3RandFloatFn = func() float64 { return 1 }
	check(t, t3BackoffDelay(1) == 600*time.Millisecond, "jitter failed")
}
func TestT3MultiHomeIsolationAndSecurity(t *testing.T) {
	saveGlobals(t)
	hA, hB := pipeHome(t), pipeHome(t)
	mkBackend := func(homes ...string) *ObserveBackend {
		be := NewObserveBackendWithOptions(ObserveOptions{DiscoverHerdr: func() []string { return nil }, ListTmux: func(context.Context) []TmuxPane { return nil }, ListProcesses: func(context.Context) []HostProcess { return nil }, DiscoverT3Homes: func() []string { return homes }, ResolveT3Binary: func(string) string { return "/fake/t3" }, RunT3Command: func(context.Context, string, []string, string) ([]byte, error) { return []byte("tok"), nil }})
		p := newPipeWS(t)
		p.onText = func(c *srvConn, rpc map[string]any) {
			if rpc["tag"] == "orchestration.subscribeShell" {
				c.chunk(rpc["id"], map[string]any{"kind": "snapshot", "snapshot": map[string]any{"snapshotSequence": 1, "threads": []any{map[string]any{"id": "same-thread", "title": "Same", "status": "running"}}}})
			}
		}
		for _, h := range homes {
			cl := be.t3WSClientFor(h, "/fake/t3")
			cl.dialT3 = p.dial
			t.Cleanup(cl.Close)
		}
		return be
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	rows, err := mkBackend(hA, hB).List(ctx)
	errOK(t, err)
	check(t, len(rows) == 2 && rows[0].Local != rows[1].Local, "multi-home rows=%d", len(rows))
	check(t, len(rows) == 2 && rows[0].Labels[t3ThreadLabelKey] == "same-thread" && rows[1].Labels[t3ThreadLabelKey] == "same-thread" && rows[0].Labels[t3HomeLabelKey] != "" && rows[0].Labels[t3HomeLabelKey] != rows[1].Labels[t3HomeLabelKey], "home labels %v %v", rows[0].Labels, rows[1].Labels)
	single, err := mkBackend(hA).List(ctx)
	errOK(t, err)
	check(t, len(single) == 1 && single[0].Labels[t3HomeLabelKey] == "" && single[0].Local == t3LocalAddress(t3ProviderToAgent(""), "same-thread"), "single compat %+v", single)
	sym, origin := t.TempDir(), t.TempDir()
	_ = os.MkdirAll(filepath.Join(sym, "userdata"), 0o700)
	_ = os.Symlink(filepath.Join(hA, "userdata", "server-runtime.json"), filepath.Join(sym, "userdata", "server-runtime.json"))
	writeRuntime(t, origin, 1234, os.Getpid(), "http://10.0.0.5:1234", "")
	_, symOK := readT3ServerRuntime(sym)
	_, originOK := readT3ServerRuntime(origin)
	t3FileOwnerUIDFn = func(os.FileInfo) (uint32, bool) { return uint32(os.Geteuid()) + 1, true }
	_, uidOK := readT3ServerRuntime(hA)
	t3FileOwnerUIDFn = t3DefaultFileOwnerUID
	now := time.Now()
	writeRuntime(t, hA, 1234, os.Getpid(), "http://127.0.0.1:1234", now.Format(time.RFC3339Nano))
	t3ProcStartTimeFn = func(int) (time.Time, bool) { return now.Add(-time.Hour), true }
	_, pidBad := readT3ServerRuntime(hA)
	t3ProcStartTimeFn = func(int) (time.Time, bool) { return now, true }
	_, pidOK := readT3ServerRuntime(hA)
	t3ProcStartTimeFn = t3DefaultProcStartTime
	check(t, !symOK && !originOK && !uidOK && !pidBad && pidOK, "security sym=%v origin=%v uid=%v pidBad=%v pidOK=%v", symOK, originOK, uidOK, pidBad, pidOK)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { http.Error(w, "", http.StatusUnauthorized) }))
	defer srv.Close()
	h401 := t.TempDir()
	port := srv.Listener.Addr().(*net.TCPAddr).Port
	writeRuntime(t, h401, port, os.Getpid(), "http://127.0.0.1:"+fmt.Sprint(port), "")
	canary := "canary-bearer-SECRET-9182"
	c401, issues := testClient(t, h401, nil, func() string { return canary })
	_, err = c401.ListThreads(ctx)
	check(t, err != nil && !strings.Contains(err.Error(), canary) && issues.Load() == 2, "401 err=%v issues=%d", err, issues.Load())
}

func TestT3WildcardHostAndProjectFreeCLIFallback(t *testing.T) {
	saveGlobals(t)
	mk := func(host, origin string) string {
		h := t.TempDir()
		_ = os.MkdirAll(filepath.Join(h, "userdata"), 0o700)
		b, _ := json.Marshal(map[string]any{"version": 1, "pid": os.Getpid(), "host": host, "port": 3773, "origin": origin})
		_ = os.WriteFile(filepath.Join(h, "userdata", "server-runtime.json"), b, 0o600)
		return h
	}
	// Wildcard listen hosts (0.0.0.0 / ::) with loopback origin or empty origin dial 127.0.0.1:3773.
	for _, tc := range []struct {
		host, origin, want string
	}{
		{"0.0.0.0", "http://127.0.0.1:3773", "127.0.0.1:3773"},
		{"::", "", "127.0.0.1:3773"},
	} {
		rt, ok := readT3ServerRuntime(mk(tc.host, tc.origin))
		check(t, ok, "wildcard host %q origin %q rejected", tc.host, tc.origin)
		addr, err := t3WSAddrForRuntime(rt)
		check(t, err == nil && addr == tc.want, "addr=%q err=%v want %q", addr, err, tc.want)
	}
	// Non-loopback, non-wildcard hosts and non-loopback origins stay rejected.
	_, badHost := readT3ServerRuntime(mk("10.0.0.5", "http://127.0.0.1:3773"))
	_, badOrigin := readT3ServerRuntime(mk("0.0.0.0", "http://10.0.0.5:3773"))
	check(t, !badHost && !badOrigin, "badHost=%v badOrigin=%v", badHost, badOrigin)

	// CLI fallback succeeds on macOS-style hosts where dirs only has HOME (no --project match).
	var sawProjectFlag bool
	be := NewObserveBackendWithOptions(ObserveOptions{
		RunT3Command: func(_ context.Context, _ string, args []string, _ string) ([]byte, error) {
			for _, a := range args {
				if a == "--project" {
					sawProjectFlag = true
					return nil, fmt.Errorf("No T3 Code project matches")
				}
			}
			return json.Marshal([]t3ThreadEntry{{ThreadID: "th-mac24", Title: "DSL 意图编译与可验证性", Status: "running", ProviderInstanceID: "agy", Model: "gemini-4-neon"}})
		},
	})
	rows, ok := be.listT3ThreadsCached(context.Background(), "/fake/t3", "/Users/flora/.t3", []string{"/Users/flora"})
	check(t, ok && len(rows) == 1 && rows[0].Title == "DSL 意图编译与可验证性" && !sawProjectFlag, "cli fallback ok=%v rows=%+v sawProject=%v", ok, rows, sawProjectFlag)
}

func TestT3ProjectWorkspaceRootCwdAndModelAgentFallback(t *testing.T) {
	// 1. Custom provider instance IDs fall back to model prefix when resolving agent.
	check(t, t3ResolveAgent("kw", "gemini-4-neon") == "agy", "kw/gemini -> agy")
	check(t, t3ResolveAgent("custom-ark", "passthrough/deepseek-v4-1-flash-261214") == "claude", "custom/deepseek -> claude")
	check(t, t3ResolveAgent("corp-openai", "gpt-5.4") == "codex", "corp/gpt -> codex")
	check(t, t3ResolveAgent("agy", "gpt-5.4") == "agy", "explicit provider wins over model")
	check(t, t3ResolveAgent("", "") == "t3_code", "empty falls back to t3_code")

	// 2. Non-worktree threads inherit shellProjects[projectId].WorkspaceRoot while explicit worktreePath wins.
	wt := "/data01/wt/feature-x"
	client := &t3WSClient{
		shellProjects: map[string]t3ProjectEntry{
			"proj-1": {ID: "proj-1", Title: "tiger", WorkspaceRoot: "/home/tiger"},
		},
		threads: map[string]t3ThreadEntry{
			"th-root": {ThreadID: "th-root", ProjectID: "proj-1", Title: "Root thread", Status: "idle"},
			"th-wt":   {ThreadID: "th-wt", ProjectID: "proj-1", Title: "Worktree thread", Status: "idle", WorktreePath: wt},
		},
	}
	rootEnt, ok1 := client.cachedThread("th-root")
	wtEnt, ok2 := client.cachedThread("th-wt")
	check(t, ok1 && rootEnt.WorktreePath == "/home/tiger", "root thread cwd=%q want /home/tiger", rootEnt.WorktreePath)
	check(t, ok2 && wtEnt.WorktreePath == wt, "wt thread cwd=%q want %q", wtEnt.WorktreePath, wt)
}
