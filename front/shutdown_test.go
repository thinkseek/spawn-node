package front

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/thinkseek/spawn-node/proto"
)

func reserveTCPAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	return addr
}

func waitTCPListening(t *testing.T, addr string, errCh <-chan error) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		select {
		case err := <-errCh:
			t.Fatalf("server exited before listening on %s: %v", addr, err)
		default:
		}
		c, err := net.DialTimeout("tcp", addr, 50*time.Millisecond)
		if err == nil {
			_ = c.Close()
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for TCP listener %s", addr)
}

func startMockCoreUnixServer(t *testing.T, handler http.Handler) string {
	t.Helper()
	sock := shortTempSock(t, "core.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(sock, 0o600); err != nil {
		_ = ln.Close()
		t.Fatal(err)
	}
	srv := &http.Server{Handler: handler}
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		_ = srv.Serve(ln)
	}()
	t.Cleanup(func() {
		_ = srv.Close()
		_ = ln.Close()
		wg.Wait()
	})
	return sock
}

func waitGoroutinesBounded(t *testing.T, baseline int, what string) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		runtime.GC()
		runtime.Gosched()
		if runtime.NumGoroutine() <= baseline {
			return
		}
		time.Sleep(15 * time.Millisecond)
	}
	t.Fatalf("goroutine count stayed elevated after %s: got %d, baseline %d", what, runtime.NumGoroutine(), baseline)
}

func TestEdgeGracefulShutdownDrainsSlowRequestAndClosesSSE(t *testing.T) {
	slowStarted := make(chan struct{})
	var slowOnce sync.Once
	releaseSlow := make(chan struct{})
	t.Cleanup(func() {
		select {
		case <-releaseSlow:
		default:
			close(releaseSlow)
		}
	})

	eventsConnected := make(chan struct{})
	var eventsOnce sync.Once
	mux := http.NewServeMux()
	mux.HandleFunc("/ipc/v1/hello", func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, `{"proto":"spawn-ipc-v1"}`)
	})
	mux.HandleFunc("/ipc/v1/events", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/x-ndjson")
		_, _ = io.WriteString(w, `{"type":"ready","latest_id":1}`+"\n")
		if f, ok := w.(http.Flusher); ok {
			f.Flush()
		}
		eventsOnce.Do(func() { close(eventsConnected) })
		<-r.Context().Done()
	})
	mux.HandleFunc("/api/slow", func(w http.ResponseWriter, r *http.Request) {
		slowOnce.Do(func() { close(slowStarted) })
		select {
		case <-releaseSlow:
		case <-r.Context().Done():
			http.Error(w, "canceled", http.StatusRequestTimeout)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"drained":true}`)
	})
	coreSock := startMockCoreUnixServer(t, mux)
	baseG := runtime.NumGoroutine()

	addr := reserveTCPAddr(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	serveErrCh := make(chan error, 1)
	go func() {
		serveErrCh <- ListenAndServe(ctx, Config{
			CoreSock:              coreSock,
			ListenAddr:            addr,
			AllowInsecureLoopback: true,
			ShutdownTimeout:       3 * time.Second,
		})
	}()
	waitTCPListening(t, addr, serveErrCh)
	<-eventsConnected

	// Open an SSE client and verify it reaches ready.
	sseClient := &http.Client{
		Transport: &http.Transport{DisableKeepAlives: true},
	}
	sseResp, err := sseClient.Get("http://" + addr + "/api/stream")
	if err != nil {
		t.Fatalf("GET /api/stream: %v", err)
	}
	sseBody := make(chan string, 1)
	go func() {
		b, _ := io.ReadAll(sseResp.Body)
		_ = sseResp.Body.Close()
		sseBody <- string(b)
	}()

	// Wait for slow in-flight API write request to enter upstream IPC handler.
	slowDone := make(chan struct {
		status int
		body   string
		err    error
	}, 1)
	go func() {
		c := &http.Client{
			Transport: &http.Transport{DisableKeepAlives: true},
			Timeout:   5 * time.Second,
		}
		resp, err := c.Post("http://"+addr+"/api/slow", "application/json", strings.NewReader(`{}`))
		if err != nil {
			slowDone <- struct {
				status int
				body   string
				err    error
			}{err: err}
			return
		}
		b, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		slowDone <- struct {
			status int
			body   string
			err    error
		}{status: resp.StatusCode, body: string(b)}
	}()
	<-slowStarted

	// Trigger graceful shutdown while both slow POST and SSE stream are active.
	cancel()

	// New connections must be refused immediately after Shutdown closes listener.
	deadline := time.Now().Add(2 * time.Second)
	for {
		c, err := net.DialTimeout("tcp", addr, 100*time.Millisecond)
		if err != nil {
			break
		}
		_ = c.Close()
		if time.Now().After(deadline) {
			t.Fatal("listener still accepting new connections after shutdown began")
		}
		time.Sleep(10 * time.Millisecond)
	}

	// Active SSE client must receive server_shutdown resync and terminate promptly.
	select {
	case sseOut := <-sseBody:
		if !strings.Contains(sseOut, "server_shutdown") {
			t.Fatalf("SSE output missing server_shutdown resync: %q", sseOut)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("active SSE stream did not close during shutdown")
	}

	// ListenAndServe must stay alive until the in-flight slow request finishes.
	select {
	case err := <-serveErrCh:
		t.Fatalf("ListenAndServe exited prematurely while slow request in flight: %v", err)
	case <-time.After(50 * time.Millisecond):
	}

	close(releaseSlow)
	res := <-slowDone
	if res.err != nil || res.status != http.StatusOK || !strings.Contains(res.body, `"drained":true`) {
		t.Fatalf("slow in-flight request failed during drain: %+v", res)
	}
	if err := <-serveErrCh; err != nil {
		t.Fatalf("ListenAndServe returned error: %v", err)
	}
	waitGoroutinesBounded(t, baseG, "edge graceful shutdown")
}

func TestNodeGWGracefulShutdownDrainsInFlightBeatAndRejectsNew(t *testing.T) {
	_, nodePriv, _ := ed25519.GenerateKey(rand.Reader)
	nodePub := nodePriv.Public().(ed25519.PublicKey)
	nodeID := proto.KeyID(nodePub)
	bootID := "0000000000000001" + "0123456789abcdef"

	beatStarted := make(chan struct{})
	var beatOnce sync.Once
	releaseBeat := make(chan struct{})
	t.Cleanup(func() {
		select {
		case <-releaseBeat:
		default:
			close(releaseBeat)
		}
	})

	mux := http.NewServeMux()
	mux.HandleFunc("/ipc/v1/hello", func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, `{"proto":"spawn-ipc-v1"}`)
	})
	mux.HandleFunc("/ipc/v1/node/key", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprintf(w, `{"node_id":%q,"pubkey_b64":%q,"boot_id":%q,"revoked":false}`,
			nodeID, base64.StdEncoding.EncodeToString(nodePub), bootID)
	})
	mux.HandleFunc("/ipc/v1/node/beat", func(w http.ResponseWriter, r *http.Request) {
		beatOnce.Do(func() { close(beatStarted) })
		select {
		case <-releaseBeat:
		case <-r.Context().Done():
			http.Error(w, "canceled", http.StatusRequestTimeout)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprintf(w, `{"ok":true,"server_time_ms":%d,"next_beat_ms":1000,"lease_ttl_s":90,"need_spec":false,"need_sync":{},"renewed":[],"fenced":[],"acked_results":[],"grants":[],"drain":false}`, time.Now().UnixMilli())
	})
	coreSock := startMockCoreUnixServer(t, mux)
	baseG := runtime.NumGoroutine()

	_, gwPriv, _ := ed25519.GenerateKey(rand.Reader)
	addr := reserveTCPAddr(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	serveErrCh := make(chan error, 1)
	go func() {
		serveErrCh <- ListenAndServeNodeGW(ctx, NodeGWConfig{
			CoreSock:        coreSock,
			ListenAddr:      addr,
			PrimaryKey:      gwPriv,
			CASDir:          t.TempDir(),
			ShutdownTimeout: 3 * time.Second,
		})
	}()
	waitTCPListening(t, addr, serveErrCh)

	hbBody, err := proto.Heartbeat{
		V:                   1,
		CellID:              "c0",
		State:               "idle",
		SpecSHA256:          strings.Repeat("0", 64),
		Capacities:          proto.Pools{},
		TmpfsBudgetMB:       proto.FreeTotal{Free: 1024, Total: 1024},
		Leases:              []proto.BeatLease{},
		LeaseResultsPending: []proto.JobEpoch{},
		WarmBases:           []string{},
		Edge:                proto.EdgeBoot,
	}.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	sreq, err := proto.NewSignedRequest(nodePriv, http.MethodPost, "/node/v1/heartbeat", nodeID, bootID, 1, uint64(time.Now().UnixMilli()), hbBody)
	if err != nil {
		t.Fatal(err)
	}

	beatDone := make(chan struct {
		status int
		err    error
	}, 1)
	go func() {
		req, _ := http.NewRequest(http.MethodPost, "http://"+addr+"/node/v1/heartbeat", bytes.NewReader(sreq.Body))
		req.Header = sreq.Headers()
		req.Header.Set("Content-Type", "application/json")
		c := &http.Client{
			Transport: &http.Transport{DisableKeepAlives: true},
			Timeout:   5 * time.Second,
		}
		resp, err := c.Do(req)
		if err != nil {
			beatDone <- struct {
				status int
				err    error
			}{err: err}
			return
		}
		_, _ = io.ReadAll(resp.Body)
		resp.Body.Close()
		beatDone <- struct {
			status int
			err    error
		}{status: resp.StatusCode}
	}()
	<-beatStarted

	cancel()
	deadline := time.Now().Add(2 * time.Second)
	for {
		c, err := net.DialTimeout("tcp", addr, 100*time.Millisecond)
		if err != nil {
			break
		}
		_ = c.Close()
		if time.Now().After(deadline) {
			t.Fatal("node-gw still accepting new connections after shutdown began")
		}
		time.Sleep(10 * time.Millisecond)
	}

	select {
	case err := <-serveErrCh:
		t.Fatalf("ListenAndServeNodeGW exited while beat in flight: %v", err)
	case <-time.After(50 * time.Millisecond):
	}

	close(releaseBeat)
	res := <-beatDone
	if res.err != nil || res.status != http.StatusOK {
		t.Fatalf("in-flight beat failed during shutdown: %+v", res)
	}
	if err := <-serveErrCh; err != nil {
		t.Fatalf("ListenAndServeNodeGW returned error: %v", err)
	}
	waitGoroutinesBounded(t, baseG, "node-gw graceful shutdown")
}

func TestOutboundGracefulShutdownDrainsSlowUDSRequestAndRejectsNew(t *testing.T) {
	started := make(chan struct{})
	var startOnce sync.Once
	release := make(chan struct{})
	t.Cleanup(func() {
		select {
		case <-release:
		default:
			close(release)
		}
	})

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		startOnce.Do(func() { close(started) })
		select {
		case <-release:
		case <-r.Context().Done():
			http.Error(w, "canceled", http.StatusRequestTimeout)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"verdict":"allow"}`)
	}))
	defer upstream.Close()
	baseG := runtime.NumGoroutine()

	sock := shortTempSock(t, "out-drain.sock")
	credDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(credDir, OutboundCredentialName), []byte("test-key\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("CREDENTIALS_DIRECTORY", credDir)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	serveErrCh := make(chan error, 1)
	go func() {
		serveErrCh <- ListenAndServeOutbound(ctx, OutboundConfig{
			OutSock:         sock,
			JevBaseURL:      upstream.URL,
			Allowlist:       []string{upstream.URL + JevSystemOnePath},
			ShutdownTimeout: 3 * time.Second,
		})
	}()

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		select {
		case err := <-serveErrCh:
			t.Fatalf("ListenAndServeOutbound exited early: %v", err)
		default:
		}
		if fi, err := os.Lstat(sock); err == nil && fi.Mode().Perm() == 0o600 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}

	udsClient := func() *http.Client {
		return &http.Client{
			Transport: &http.Transport{
				DisableKeepAlives: true,
				DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
					return (&net.Dialer{}).DialContext(ctx, "unix", sock)
				},
			},
			Timeout: 5 * time.Second,
		}
	}

	reqBody, _ := json.Marshal(map[string]any{
		"target_url": upstream.URL + JevSystemOnePath,
		"payload":    map[string]any{"x": 1},
	})
	callDone := make(chan struct {
		status int
		body   string
		err    error
	}, 1)
	go func() {
		resp, err := udsClient().Post("http://spawn-out/out/v1/jev/call", "application/json", bytes.NewReader(reqBody))
		if err != nil {
			callDone <- struct {
				status int
				body   string
				err    error
			}{err: err}
			return
		}
		b, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		callDone <- struct {
			status int
			body   string
			err    error
		}{status: resp.StatusCode, body: string(b)}
	}()
	<-started

	cancel()

	// New UDS requests must fail once shutdown closes the listener.
	newDeadline := time.Now().Add(2 * time.Second)
	for {
		resp, err := (&http.Client{
			Transport: &http.Transport{
				DisableKeepAlives: true,
				DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
					return (&net.Dialer{Timeout: 100 * time.Millisecond}).DialContext(ctx, "unix", sock)
				},
			},
			Timeout: 200 * time.Millisecond,
		}).Get("http://spawn-out/out/v1/health")
		if err != nil {
			break
		}
		resp.Body.Close()
		if time.Now().After(newDeadline) {
			t.Fatal("outbound UDS listener still accepted new request after shutdown")
		}
		time.Sleep(10 * time.Millisecond)
	}

	select {
	case err := <-serveErrCh:
		t.Fatalf("ListenAndServeOutbound exited while UDS request in flight: %v", err)
	case <-time.After(50 * time.Millisecond):
	}

	close(release)
	res := <-callDone
	if res.err != nil || res.status != http.StatusOK || !strings.Contains(res.body, `"allow"`) {
		t.Fatalf("in-flight outbound call failed: %+v", res)
	}
	if err := <-serveErrCh; err != nil {
		t.Fatalf("ListenAndServeOutbound returned error: %v", err)
	}
	if _, err := os.Lstat(sock); !os.IsNotExist(err) {
		t.Fatalf("out.sock still exists after shutdown cleanup: %v", err)
	}
	waitGoroutinesBounded(t, baseG, "outbound graceful shutdown")
}

func TestFrontShutdownTimeoutForcesCloseNoGoroutineLeak(t *testing.T) {
	started := make(chan struct{})
	var startOnce sync.Once
	blockForever := make(chan struct{})
	t.Cleanup(func() {
		select {
		case <-blockForever:
		default:
			close(blockForever)
		}
	})

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		_ = r.Body.Close()
		startOnce.Do(func() { close(started) })
		select {
		case <-blockForever:
		case <-r.Context().Done():
		}
	}))
	defer upstream.Close()
	defer func() {
		select {
		case <-blockForever:
		default:
			close(blockForever)
		}
	}()
	baseG := runtime.NumGoroutine()

	sock := shortTempSock(t, "out-timeout.sock")
	credDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(credDir, OutboundCredentialName), []byte("test-key\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("CREDENTIALS_DIRECTORY", credDir)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	serveErrCh := make(chan error, 1)
	go func() {
		serveErrCh <- ListenAndServeOutbound(ctx, OutboundConfig{
			OutSock:         sock,
			JevBaseURL:      upstream.URL,
			Allowlist:       []string{upstream.URL + JevSystemOnePath},
			ShutdownTimeout: 100 * time.Millisecond,
		})
	}()

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if _, err := os.Lstat(sock); err == nil {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}

	reqBody, _ := json.Marshal(map[string]any{
		"target_url": upstream.URL + JevSystemOnePath,
		"payload":    map[string]any{"x": 1},
	})
	clientDone := make(chan struct{})
	go func() {
		defer close(clientDone)
		c := &http.Client{
			Transport: &http.Transport{
				DisableKeepAlives: true,
				DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
					return (&net.Dialer{}).DialContext(ctx, "unix", sock)
				},
			},
			Timeout: 3 * time.Second,
		}
		resp, err := c.Post("http://spawn-out/out/v1/jev/call", "application/json", bytes.NewReader(reqBody))
		if err == nil {
			_, _ = io.ReadAll(resp.Body)
			resp.Body.Close()
		}
	}()
	<-started

	cancel()
	select {
	case err := <-serveErrCh:
		if err == nil {
			t.Fatal("expected deadline error when shutdown timeout expires with stuck handler")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("ListenAndServeOutbound hung past shutdown timeout")
	}
	<-clientDone
	waitGoroutinesBounded(t, baseG, "outbound forced close timeout")
}

// Verify WaitReadyContext wakes promptly when StreamHub.Shutdown fires.
func TestStreamHubShutdownUnblocksWaitReady(t *testing.T) {
	hub := NewStreamHub(nil, NewCache(time.Second))
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	done := make(chan struct{})
	go func() {
		hub.WaitReadyContext(ctx, 5*time.Second)
		close(done)
	}()
	time.Sleep(20 * time.Millisecond)
	hub.Shutdown()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("WaitReadyContext did not unblock on StreamHub.Shutdown")
	}
	if hub.WaitReadyContext(ctx, 10*time.Millisecond); !hub.isShutdown() {
		t.Fatal("expected StreamHub.isShutdown() == true")
	}
	// Idempotent second shutdown must not panic.
	hub.Shutdown()
}
