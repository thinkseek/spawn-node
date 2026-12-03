package agentexec

import (
	"bufio"
	"context"
	"encoding/binary"
	"encoding/json"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/thinkseek/spawn-node/proto"
)

type recordedHerdrCall struct {
	Method string
	Params map[string]any
}

func startFakeBridgeHerdr(t *testing.T, sockPath string, framedSupported bool) (func(), *[]recordedHerdrCall, *sync.Mutex) {
	t.Helper()
	_ = os.Remove(sockPath)
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatalf("listen fake herdr: %v", err)
	}
	_ = os.Chmod(sockPath, 0o600)

	var (
		mu    sync.Mutex
		calls []recordedHerdrCall
		wg    sync.WaitGroup
	)
	record := func(m string, p map[string]any) {
		mu.Lock()
		calls = append(calls, recordedHerdrCall{Method: m, Params: p})
		mu.Unlock()
	}

	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			wg.Add(1)
			go func(conn net.Conn) {
				defer wg.Done()
				defer conn.Close()
				br := bufio.NewReader(conn)
				line, err := br.ReadBytes('\n')
				if err != nil {
					return
				}
				var req struct {
					ID     any            `json:"id"`
					Method string         `json:"method"`
					Params map[string]any `json:"params"`
				}
				if err := json.Unmarshal(line, &req); err != nil {
					return
				}
				record(req.Method, req.Params)

				if req.Method == "hello" {
					if f, ok := req.Params["framed"].(bool); ok && f {
						resp, _ := json.Marshal(map[string]any{
							"jsonrpc": "2.0",
							"id":      req.ID,
							"result":  map[string]any{"generation": 1, "framed": framedSupported},
						})
						_, _ = conn.Write(append(resp, '\n'))
						if !framedSupported {
							return
						}
						// Read channel-0 terminal.attach request.
						ch, wt, pl, err := readHerdrWireFrame(br)
						if err != nil || ch != 0 || wt != proto.WireData {
							return
						}
						var areq struct {
							ID     any            `json:"id"`
							Method string         `json:"method"`
							Params map[string]any `json:"params"`
						}
						_ = json.Unmarshal(pl, &areq)
						record(areq.Method, areq.Params)
						resize, _ := areq.Params["resize_notifications"].(bool)
						reply, _ := json.Marshal(map[string]any{
							"jsonrpc": "2.0",
							"id":      areq.ID,
							"result": map[string]any{
								"channel":              7,
								"resize_notifications": resize,
							},
						})
						_, _ = conn.Write(proto.EncodeHerdrWireFrame(0, proto.WireData, reply))
						if resize {
							var sz [4]byte
							binary.LittleEndian.PutUint16(sz[0:2], 80)
							binary.LittleEndian.PutUint16(sz[2:4], 24)
							_, _ = conn.Write(proto.EncodeHerdrWireFrame(7, proto.WireResize, sz[:]))
						}
						_, _ = conn.Write(proto.EncodeHerdrWireFrame(7, proto.WireData, []byte("styled\x1b[?9001l")))
						// Expect CREDIT and/or CLOSE back on channel 7.
						for {
							rCh, rWt, rPl, err := readHerdrWireFrame(br)
							if err != nil {
								return
							}
							if rCh == 7 && rWt == proto.WireCredit && len(rPl) == 4 && !resize {
								// Snapshot capture will now close.
								continue
							}
							if rCh == 7 && rWt == proto.WireCredit && resize {
								_, _ = conn.Write(proto.EncodeHerdrWireFrame(7, proto.WireClose, []byte("done")))
								return
							}
							if rCh == 7 && rWt == proto.WireClose {
								return
							}
						}
					}
				}

				writeJSON := func(res any) {
					b, _ := json.Marshal(map[string]any{
						"jsonrpc": "2.0",
						"id":      req.ID,
						"result":  res,
					})
					_, _ = conn.Write(append(b, '\n'))
				}
				switch req.Method {
				case "terminal.list":
					writeJSON(map[string]any{
						"terminals": []map[string]any{
							{
								"address": "t1",
								"name":    "t1",
								"labels": map[string]string{
									"spawn_owner":    "supervisor",
									"spawn_terminal": "t1",
								},
								"state":  "running",
								"pid":    os.Getpid(),
								"cwd":    "/tmp/ws",
								"title":  "Claude",
								"argv":   []string{"claude"},
								"cols":   80,
								"rows":   24,
								"turn":   2,
								"keep":   true,
								"status": map[string]any{"state": "idle", "app": "claude"},
							},
							{
								"address": "ext1",
								"labels":  map[string]string{},
								"state":   "running",
								"pid":     os.Getpid(),
								"argv":    []string{"zsh"},
								"cols":    80,
								"rows":    24,
							},
						},
					})
				case "terminal.get":
					term, _ := req.Params["terminal"].(string)
					switch term {
					case "t1":
						writeJSON(map[string]any{
							"address": "t1",
							"labels": map[string]string{
								"spawn_owner":    "supervisor",
								"spawn_terminal": "t1",
							},
							"state":  "running",
							"pid":    os.Getpid(),
							"cols":   80,
							"rows":   24,
							"turn":   2,
							"status": map[string]any{"state": "idle", "app": "claude"},
						})
					case "ext1":
						writeJSON(map[string]any{
							"address": "ext1",
							"labels":  map[string]string{},
							"state":   "running",
							"pid":     os.Getpid(),
							"cols":    80,
							"rows":    24,
						})
					default:
						b, _ := json.Marshal(map[string]any{
							"jsonrpc": "2.0",
							"id":      req.ID,
							"error": map[string]any{
								"code":    -32001,
								"message": "not found",
								"data":    map[string]any{"kind": "not_found"},
							},
						})
						_, _ = conn.Write(append(b, '\n'))
					}
				case "terminal.read":
					writeJSON(map[string]any{"text": "fallback plain\n", "how": "screen", "complete": true})
				case "terminal.send":
					writeJSON(map[string]any{"status": "working", "turn": 3, "started": true})
				case "terminal.keys":
					writeJSON(map[string]any{"status": "idle", "turn": 4})
				case "terminal.interrupt":
					writeJSON(map[string]any{"outcome": "stopped", "key": "ctrl+c"})
				case "terminal.wait":
					writeJSON(map[string]any{"terminal": "t1", "ended": true, "reason": "output", "status": "idle", "turn": 5})
				}
			}(c)
		}
	}()

	stop := func() {
		_ = ln.Close()
		wg.Wait()
	}
	return stop, &calls, &mu
}

func TestHerdrDiscoveryListSnapshotRPCAndObserveStream(t *testing.T) {
	dir, err := os.MkdirTemp("/tmp", "hdisc-*")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	sock := filepath.Join(dir, "default.sock")
	stop, calls, mu := startFakeBridgeHerdr(t, sock, true)
	defer stop()

	// Internal .holder.<id>.sock and .tmp.sock files in the runtime directory must be ignored.
	holderLn, err := net.Listen("unix", filepath.Join(dir, "default.holder.1234abcd.sock"))
	if err != nil {
		t.Fatal(err)
	}
	defer holderLn.Close()

	t.Setenv("HC_SOCKET", sock)
	disc := NewHerdrDiscoveryIsolated(sock, dir)
	// Same socket in explicit, HC_SOCKET, and dir scan must deduplicate to 1 and skip holder sockets.
	if got := disc.DiscoverSockets(); len(got) != 1 || got[0] != sock {
		t.Fatalf("DiscoverSockets=%v want [%s]", got, sock)
	}

	ctx := context.Background()
	list, err := disc.ListTerminals(ctx)
	if err != nil || len(list) != 2 {
		t.Fatalf("ListTerminals=%d err=%v", len(list), err)
	}
	if list[0].Origin.Kind != "spawn_managed" || list[1].Origin.Kind != "external" {
		t.Fatalf("unexpected origins: %+v", list)
	}
	var t1Local, extLocal string
	for _, item := range list {
		if strings.HasSuffix(item.Local, "--t1") {
			t1Local = item.Local
		} else if strings.HasSuffix(item.Local, "--ext1") {
			extLocal = item.Local
		}
	}
	if !strings.HasPrefix(t1Local, "s") || !strings.HasPrefix(extLocal, "s") {
		t.Fatalf("expected socket-qualified locals, got %+v", list)
	}

	// External terminal refused under SpawnManagedOnly.
	if _, rpcErr := disc.Snapshot(ctx, extLocal, proto.BridgeScopeSpawnManagedOnly); rpcErr == nil || rpcErr.Status != 403 {
		t.Fatalf("expected 403 for external snapshot, got %+v", rpcErr)
	}

	// Live styled snapshot over framed observe=true.
	snap, rpcErr := disc.Snapshot(ctx, t1Local, proto.BridgeScopeSpawnManagedOnly)
	if rpcErr != nil || snap.Local != t1Local || snap.RawVT == nil || !strings.Contains(*snap.RawVT, "styled") {
		t.Fatalf("Snapshot failed: snap=%+v rpcErr=%+v", snap, rpcErr)
	}

	// All 4 RPC commands translate ms -> float64(s) locally over UDS.
	wt := uint64(1500)
	onlyIf := "idle"
	sendRes, rpcErr := disc.ExecuteRPC(ctx, t1Local, proto.BridgeScopeSpawnManagedOnly, proto.BridgeRpcCommand{
		Method:        "terminal.send",
		Text:          "hi",
		Force:         false,
		OnlyIf:        &onlyIf,
		WaitTimeoutMs: &wt,
	})
	if rpcErr != nil || sendRes.Turn != 3 || sendRes.Started == nil || !*sendRes.Started {
		t.Fatalf("terminal.send failed: %+v err=%+v", sendRes, rpcErr)
	}
	keysRes, rpcErr := disc.ExecuteRPC(ctx, t1Local, proto.BridgeScopeSpawnManagedOnly, proto.BridgeRpcCommand{
		Method: "terminal.keys",
		Keys:   []string{"Enter"},
	})
	if rpcErr != nil || keysRes.Turn != 4 {
		t.Fatalf("terminal.keys failed: %+v err=%+v", keysRes, rpcErr)
	}
	intMs := uint64(500)
	intRes, rpcErr := disc.ExecuteRPC(ctx, t1Local, proto.BridgeScopeSpawnManagedOnly, proto.BridgeRpcCommand{
		Method:             "terminal.interrupt",
		InterruptTimeoutMs: &intMs,
	})
	if rpcErr != nil || intRes.Outcome != "stopped" {
		t.Fatalf("terminal.interrupt failed: %+v err=%+v", intRes, rpcErr)
	}
	needle := "READY"
	waitRes, rpcErr := disc.ExecuteRPC(ctx, t1Local, proto.BridgeScopeSpawnManagedOnly, proto.BridgeRpcCommand{
		Method:         "terminal.wait",
		OutputContains: &needle,
		WaitMs:         2500,
	})
	if rpcErr != nil || waitRes.Reason != "output" || !waitRes.Ended || waitRes.Terminal != t1Local || waitRes.Turn != 5 {
		t.Fatalf("terminal.wait failed: %+v err=%+v", waitRes, rpcErr)
	}

	// Open live observe stream -> expect RESIZE + DATA + CREDIT -> CLOSE.
	obs, resizeNotify, rpcErr := disc.OpenObserveAttach(ctx, t1Local, proto.BridgeScopeAll, 80, 24)
	if rpcErr != nil || !resizeNotify {
		t.Fatalf("OpenObserveAttach: resize=%v rpcErr=%+v", resizeNotify, rpcErr)
	}
	defer obs.Close()

	f1, err := obs.NextFrame(ctx)
	if err != nil || f1.WireType != proto.WireResize || len(f1.Payload) != 4 {
		t.Fatalf("expected WireResize first, got %+v err=%v", f1, err)
	}
	f2, err := obs.NextFrame(ctx)
	if err != nil || f2.WireType != proto.WireData || string(f2.Payload) != "styled\x1b[?9001l" {
		t.Fatalf("expected WireData, got %+v err=%v", f2, err)
	}
	if err := obs.SendCredit(uint32(len(f2.Payload))); err != nil {
		t.Fatalf("SendCredit: %v", err)
	}
	f3, err := obs.NextFrame(ctx)
	if err != nil && err != io.EOF {
		t.Fatalf("expected WireClose/EOF, got err=%v", err)
	}
	if err == nil && f3.WireType != proto.WireClose {
		t.Fatalf("expected WireClose, got %+v", f3)
	}

	mu.Lock()
	defer mu.Unlock()
	sawObserveAttach := false
	sawAllList := false
	for _, c := range *calls {
		if c.Method == "terminal.list" {
			if allFlag, _ := c.Params["all"].(bool); allFlag {
				sawAllList = true
			}
		}
		if c.Method == "terminal.attach" {
			if ob, _ := c.Params["observe"].(bool); ob {
				sawObserveAttach = true
			}
		}
		if c.Method == "terminal.wait" {
			if c.Params["timeout"] != 2.5 || c.Params["output"] != "READY" || c.Params["terminal"] != "t1" {
				t.Fatalf("terminal.wait params mismatch: %+v", c.Params)
			}
		}
	}
	if !sawAllList {
		t.Fatal("expected all: true in terminal.list params")
	}
	if !sawObserveAttach {
		t.Fatal("expected observe: true in terminal.attach params")
	}
}

func startCustomMockHerdr(t *testing.T, sockPath string, handler func(conn net.Conn, br *bufio.Reader)) func() {
	t.Helper()
	_ = os.Remove(sockPath)
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatalf("listen mock herdr: %v", err)
	}
	_ = os.Chmod(sockPath, 0o600)
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			wg.Add(1)
			go func(conn net.Conn) {
				defer wg.Done()
				defer conn.Close()
				handler(conn, bufio.NewReader(conn))
			}(c)
		}
	}()
	return func() {
		_ = ln.Close()
		wg.Wait()
	}
}

func TestHerdrDiscoveryRetainsExitedTerminalsInList(t *testing.T) {
	dir, err := os.MkdirTemp("/tmp", "hret-*")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	_ = os.Chmod(dir, 0o700)

	sock := filepath.Join(dir, "ret.sock")
	stop := startCustomMockHerdr(t, sock, func(conn net.Conn, br *bufio.Reader) {
		line, err := br.ReadBytes('\n')
		if err != nil {
			return
		}
		var req struct {
			ID     any            `json:"id"`
			Method string         `json:"method"`
			Params map[string]any `json:"params"`
		}
		_ = json.Unmarshal(line, &req)
		if req.Method != "terminal.list" {
			return
		}
		allFlag, _ := req.Params["all"].(bool)
		terms := []map[string]any{}
		if allFlag {
			terms = append(terms, map[string]any{
				"address": "exited1",
				"labels":  map[string]string{"spawn_owner": "supervisor", "spawn_terminal": "exited1"},
				"state":   "finished",
				"exit":    0,
				"keep":    true,
				"cols":    80,
				"rows":    24,
			})
		}
		b, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": req.ID, "result": map[string]any{"terminals": terms}})
		_, _ = conn.Write(append(b, '\n'))
	})
	defer stop()

	disc := NewHerdrDiscoveryIsolated("", dir)
	list, err := disc.ListTerminals(context.Background())
	if err != nil || len(list) != 1 || list[0].State.State != "exited" || !strings.HasSuffix(list[0].Local, "--exited1") {
		t.Fatalf("expected retained exited terminal, got %+v err=%v", list, err)
	}
}

func TestHerdrDiscoveryMultiSocketQualifiedRoutingFailsClosed(t *testing.T) {
	dir, err := os.MkdirTemp("/tmp", "hms-*")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	_ = os.Chmod(dir, 0o700)

	sockA := filepath.Join(dir, "a.sock")
	sockB := filepath.Join(dir, "b.sock")
	stopA, _, _ := startFakeBridgeHerdr(t, sockA, true)
	stopB, callsB, muB := startFakeBridgeHerdr(t, sockB, true)
	defer stopB()

	disc := NewHerdrDiscoveryIsolated("", dir)
	ctx := context.Background()
	list, err := disc.ListTerminals(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var aT1, bT1 string
	for _, it := range list {
		if strings.HasSuffix(it.Local, "--t1") {
			if strings.HasPrefix(it.Local, "s"+socketTag(sockA)+"--") {
				aT1 = it.Local
			} else if strings.HasPrefix(it.Local, "s"+socketTag(sockB)+"--") {
				bT1 = it.Local
			}
		}
	}
	if aT1 == "" || bT1 == "" || aT1 == bT1 {
		t.Fatalf("expected two distinct qualified t1 addresses, got a=%q b=%q", aT1, bT1)
	}

	// Unqualified ambiguous "t1" must fail closed with 409.
	if _, rpcErr := disc.ExecuteRPC(ctx, "t1", proto.BridgeScopeAll, proto.BridgeRpcCommand{
		Method: "terminal.keys",
		Keys:   []string{"Enter"},
	}); rpcErr == nil || rpcErr.Status != 409 {
		t.Fatalf("expected 409 ambiguous_address for bare t1, got %+v", rpcErr)
	}

	// Remove a.sock and verify sending to aT1 fails closed without touching b.sock.
	stopA()
	_ = os.Remove(sockA)
	if _, rpcErr := disc.ExecuteRPC(ctx, aT1, proto.BridgeScopeAll, proto.BridgeRpcCommand{
		Method: "terminal.send",
		Text:   "wrong-target",
		Force:  true,
	}); rpcErr == nil || (rpcErr.Status != 404 && rpcErr.Status != 503) {
		t.Fatalf("expected 404/503 fail-closed when a.sock disappeared, got %+v", rpcErr)
	}

	muB.Lock()
	for _, c := range *callsB {
		if c.Method == "terminal.send" {
			muB.Unlock()
			t.Fatalf("stale route leaked terminal.send onto b.sock: %+v", c)
		}
	}
	muB.Unlock()
}

func TestHerdrDiscoveryLongRPCHonorsDeadlineAndAfterTurnEndedTrue(t *testing.T) {
	dir, err := os.MkdirTemp("/tmp", "hlrpc-*")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	_ = os.Chmod(dir, 0o700)

	sock := filepath.Join(dir, "slow.sock")
	stop := startCustomMockHerdr(t, sock, func(conn net.Conn, br *bufio.Reader) {
		line, err := br.ReadBytes('\n')
		if err != nil {
			return
		}
		var req struct {
			ID     any    `json:"id"`
			Method string `json:"method"`
		}
		_ = json.Unmarshal(line, &req)
		if req.Method != "terminal.get" {
			time.Sleep(180 * time.Millisecond)
		}
		var result any
		switch req.Method {
		case "terminal.get":
			result = map[string]any{
				"address": "t1",
				"labels":  map[string]string{"spawn_owner": "supervisor", "spawn_terminal": "t1"},
				"state":   "running",
				"pid":     os.Getpid(),
				"turn":    5,
				"status":  map[string]any{"state": "idle"},
			}
		case "terminal.send":
			result = map[string]any{"status": "idle", "turn": 6, "started": true}
		case "terminal.interrupt":
			result = map[string]any{"outcome": "stopped"}
		case "terminal.wait":
			result = map[string]any{"terminal": "t1", "ended": true, "reason": "status", "status": "idle", "turn": 6}
		}
		b, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": req.ID, "result": result})
		_, _ = conn.Write(append(b, '\n'))
	})
	defer stop()

	disc := NewHerdrDiscoveryIsolated(sock)
	// Shorter than server's 180ms sleep so c.call would fail if request deadline wasn't honored.
	disc.rpcClientTimeout = 50 * time.Millisecond
	ctx := context.Background()
	wt := uint64(600)
	if _, rpcErr := disc.ExecuteRPC(ctx, "t1", proto.BridgeScopeAll, proto.BridgeRpcCommand{
		Method:        "terminal.send",
		Text:          "hi",
		Force:         true,
		WaitTimeoutMs: &wt,
	}); rpcErr != nil {
		t.Fatalf("slow terminal.send should succeed under wait budget: %+v", rpcErr)
	}
	if _, rpcErr := disc.ExecuteRPC(ctx, "t1", proto.BridgeScopeAll, proto.BridgeRpcCommand{
		Method:             "terminal.interrupt",
		InterruptTimeoutMs: &wt,
	}); rpcErr != nil {
		t.Fatalf("slow terminal.interrupt should succeed under wait budget: %+v", rpcErr)
	}
	if _, rpcErr := disc.ExecuteRPC(ctx, "t1", proto.BridgeScopeAll, proto.BridgeRpcCommand{
		Method: "terminal.wait",
		WaitMs: 600,
	}); rpcErr != nil {
		t.Fatalf("slow terminal.wait should succeed under wait budget: %+v", rpcErr)
	}

	prevTurn := uint64(2)
	qT1, ok := qualifyLocal(sock, "t1")
	if !ok {
		t.Fatal("qualifyLocal failed")
	}
	fastRes, rpcErr := disc.ExecuteRPC(ctx, qT1, proto.BridgeScopeAll, proto.BridgeRpcCommand{
		Method:    "terminal.wait",
		AfterTurn: &prevTurn,
		WaitMs:    600,
	})
	if rpcErr != nil || fastRes.Reason != "status" || !fastRes.Ended || fastRes.Terminal != qT1 {
		t.Fatalf("after_turn fast path must set Ended:true, got %+v err=%+v", fastRes, rpcErr)
	}
}

func TestHerdrDiscoveryOversizedVTSnapshotFallsBackToBoundedPlainText(t *testing.T) {
	dir, err := os.MkdirTemp("/tmp", "hovt-*")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	_ = os.Chmod(dir, 0o700)

	sock := filepath.Join(dir, "big.sock")
	stop := startCustomMockHerdr(t, sock, func(conn net.Conn, br *bufio.Reader) {
		line, err := br.ReadBytes('\n')
		if err != nil {
			return
		}
		var req struct {
			ID     any    `json:"id"`
			Method string `json:"method"`
		}
		_ = json.Unmarshal(line, &req)
		if req.Method == "hello" {
			resp, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": req.ID, "result": map[string]any{"generation": 1, "framed": true}})
			_, _ = conn.Write(append(resp, '\n'))
			ch, wt, pl, err := readHerdrWireFrame(br)
			if err != nil || ch != 0 || wt != proto.WireData {
				return
			}
			var areq struct {
				ID any `json:"id"`
			}
			_ = json.Unmarshal(pl, &areq)
			reply, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": areq.ID, "result": map[string]any{"channel": 3, "resize_notifications": false}})
			_, _ = conn.Write(proto.EncodeHerdrWireFrame(0, proto.WireData, reply))
			// 64 KiB of ESC bytes expands to ~393 KiB JSON (\u001b), overflowing 256 KiB bridge cap.
			escVT := strings.Repeat("\x1b", 64*1024) + "\x1b[?9001l"
			_, _ = conn.Write(proto.EncodeHerdrWireFrame(3, proto.WireData, []byte(escVT)))
			_, _ = conn.Write(proto.EncodeHerdrWireFrame(3, proto.WireClose, nil))
			return
		}
		var result any
		switch req.Method {
		case "terminal.get":
			result = map[string]any{
				"address": "t1",
				"labels":  map[string]string{"spawn_owner": "supervisor", "spawn_terminal": "t1"},
				"state":   "running",
				"pid":     os.Getpid(),
				"cols":    80,
				"rows":    24,
			}
		case "terminal.read":
			// 70K UTF-8 "中\x1b" sequences (~280 KiB + escaping) triggers UTF-8 rune-safe truncation.
			plain := strings.Repeat("中\x1b", 70*1024)
			result = map[string]any{"text": plain, "how": "screen", "complete": true}
		}
		b, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": req.ID, "result": result})
		_, _ = conn.Write(append(b, '\n'))
	})
	defer stop()

	disc := NewHerdrDiscoveryIsolated(sock)
	snap, rpcErr := disc.Snapshot(context.Background(), "t1", proto.BridgeScopeAll)
	if rpcErr != nil {
		t.Fatalf("Snapshot failed: %+v", rpcErr)
	}
	if snap.RawVT != nil || snap.RawText == nil || snap.Complete || snap.Why == nil || !utf8.ValidString(*snap.RawText) {
		t.Fatalf("expected UTF-8 bounded incomplete plain-text fallback, got rawVT=%v complete=%v why=%v", snap.RawVT != nil, snap.Complete, snap.Why)
	}
	raw, err := (&proto.BridgeFrame{
		Kind:         "snapshot_resp",
		SnapshotResp: &proto.BridgeSnapshotResponse{ID: "s_1", Snapshot: snap},
	}).Encode()
	if err != nil || len(raw) > proto.MaxBridgeWSPayload {
		t.Fatalf("encoded snapshot exceeds 256 KiB: len=%d err=%v", len(raw), err)
	}
}

func TestHerdrDiscoveryInconclusiveBareLookupFailsClosed(t *testing.T) {
	dir, err := os.MkdirTemp("/tmp", "hinc-*")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	_ = os.Chmod(dir, 0o700)

	releaseHang := make(chan struct{})
	sockA := filepath.Join(dir, "a_hang.sock")
	stopA := startCustomMockHerdr(t, sockA, func(_ net.Conn, br *bufio.Reader) {
		line, err := br.ReadBytes('\n')
		if err != nil {
			return
		}
		var req struct {
			Method string `json:"method"`
		}
		_ = json.Unmarshal(line, &req)
		if req.Method == "terminal.send" || req.Method == "terminal.keys" || req.Method == "terminal.interrupt" {
			t.Errorf("inconclusive socket unexpectedly received mutating RPC %s", req.Method)
			return
		}
		<-releaseHang
	})

	var bSends atomic.Int32
	sockB := filepath.Join(dir, "b_ok.sock")
	stopB := startCustomMockHerdr(t, sockB, func(conn net.Conn, br *bufio.Reader) {
		line, err := br.ReadBytes('\n')
		if err != nil {
			return
		}
		var req struct {
			ID     any    `json:"id"`
			Method string `json:"method"`
		}
		_ = json.Unmarshal(line, &req)
		var result any
		switch req.Method {
		case "terminal.get":
			result = map[string]any{
				"address": "t1",
				"labels":  map[string]string{"spawn_owner": "supervisor", "spawn_terminal": "t1"},
				"state":   "running",
				"pid":     os.Getpid(),
			}
		case "terminal.send":
			bSends.Add(1)
			result = map[string]any{"status": "idle", "turn": 2, "started": true}
		}
		b, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": req.ID, "result": result})
		_, _ = conn.Write(append(b, '\n'))
	})
	defer func() {
		close(releaseHang)
		stopA()
		stopB()
	}()

	disc := NewHerdrDiscoveryIsolated("", dir)
	disc.lookupTimeout = 80 * time.Millisecond
	disc.rpcClientTimeout = 80 * time.Millisecond

	ctx := context.Background()
	_, rpcErr := disc.ExecuteRPC(ctx, "t1", proto.BridgeScopeSpawnManagedOnly, proto.BridgeRpcCommand{
		Method: "terminal.send",
		Text:   "hello",
		Force:  true,
	})
	if rpcErr == nil || rpcErr.Status != 409 || rpcErr.Kind != "ambiguous_address" {
		t.Fatalf("expected 409 ambiguous_address when another socket is inconclusive, got %+v", rpcErr)
	}
	if bSends.Load() != 0 {
		t.Fatalf("responding socket received %d terminal.send calls despite inconclusive sibling lookup", bSends.Load())
	}

	qB, ok := qualifyLocal(sockB, "t1")
	if !ok {
		t.Fatal("qualifyLocal failed")
	}
	res, rpcErr := disc.ExecuteRPC(ctx, qB, proto.BridgeScopeSpawnManagedOnly, proto.BridgeRpcCommand{
		Method: "terminal.send",
		Text:   "hello-qualified",
		Force:  true,
	})
	if rpcErr != nil || res == nil || bSends.Load() != 1 {
		t.Fatalf("qualified RPC on sockB failed: res=%+v err=%+v sends=%d", res, rpcErr, bSends.Load())
	}

	// Verify bare lookup succeeds when sibling definitively returns not_found.
	dir2, err := os.MkdirTemp("/tmp", "hnf-*")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir2)
	_ = os.Chmod(dir2, 0o700)

	stopC := startCustomMockHerdr(t, filepath.Join(dir2, "c_notfound.sock"), func(conn net.Conn, br *bufio.Reader) {
		line, err := br.ReadBytes('\n')
		if err != nil {
			return
		}
		var req struct {
			ID any `json:"id"`
		}
		_ = json.Unmarshal(line, &req)
		b, _ := json.Marshal(map[string]any{
			"jsonrpc": "2.0",
			"id":      req.ID,
			"error":   map[string]any{"code": -32000, "message": "not found", "data": map[string]any{"kind": "not_found"}},
		})
		_, _ = conn.Write(append(b, '\n'))
	})
	defer stopC()

	var dSends atomic.Int32
	stopD := startCustomMockHerdr(t, filepath.Join(dir2, "d_ok.sock"), func(conn net.Conn, br *bufio.Reader) {
		line, err := br.ReadBytes('\n')
		if err != nil {
			return
		}
		var req struct {
			ID     any    `json:"id"`
			Method string `json:"method"`
		}
		_ = json.Unmarshal(line, &req)
		var result any
		switch req.Method {
		case "terminal.get":
			result = map[string]any{
				"address": "t1",
				"labels":  map[string]string{"spawn_owner": "supervisor", "spawn_terminal": "t1"},
				"state":   "running",
				"pid":     os.Getpid(),
			}
		case "terminal.send":
			dSends.Add(1)
			result = map[string]any{"status": "idle", "turn": 3, "started": true}
		}
		b, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": req.ID, "result": result})
		_, _ = conn.Write(append(b, '\n'))
	})
	defer stopD()

	disc2 := NewHerdrDiscoveryIsolated("", dir2)
	if _, rpcErr := disc2.ExecuteRPC(ctx, "t1", proto.BridgeScopeSpawnManagedOnly, proto.BridgeRpcCommand{
		Method: "terminal.send",
		Text:   "hello-bare",
		Force:  true,
	}); rpcErr != nil || dSends.Load() != 1 {
		t.Fatalf("bare lookup with definitive not_found sibling should succeed, got err=%+v sends=%d", rpcErr, dSends.Load())
	}
}

func TestHerdrDiscoverySlowPeerAndStalledSocketDoNotHideHealthyTerminals(t *testing.T) {
	if got := NewHerdrDiscovery("").effectiveListTimeout(); got != HerdrListTimeout {
		t.Fatalf("default effectiveListTimeout = %v, want %v", got, HerdrListTimeout)
	}

	dir, err := os.MkdirTemp("/tmp", "hslow-*")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	_ = os.Chmod(dir, 0o700)

	releaseHang := make(chan struct{})
	stopHang := startCustomMockHerdr(t, filepath.Join(dir, "01_hang.sock"), func(_ net.Conn, br *bufio.Reader) {
		_, _ = br.ReadBytes('\n')
		<-releaseHang
	})
	stopSlow := startCustomMockHerdr(t, filepath.Join(dir, "02_slow.sock"), func(conn net.Conn, br *bufio.Reader) {
		line, err := br.ReadBytes('\n')
		if err != nil {
			return
		}
		var req struct {
			ID any `json:"id"`
		}
		_ = json.Unmarshal(line, &req)
		time.Sleep(120 * time.Millisecond)
		res, _ := json.Marshal(map[string]any{
			"jsonrpc": "2.0",
			"id":      req.ID,
			"result": []map[string]any{{
				"address": "t_slow",
				"labels":  map[string]string{"spawn_owner": "supervisor", "spawn_terminal": "s1"},
				"state":   "running",
				"pid":     os.Getpid(),
				"cols":    80,
				"rows":    24,
			}},
		})
		_, _ = conn.Write(append(res, '\n'))
	})
	stopFast := startCustomMockHerdr(t, filepath.Join(dir, "03_fast.sock"), func(conn net.Conn, br *bufio.Reader) {
		line, err := br.ReadBytes('\n')
		if err != nil {
			return
		}
		var req struct {
			ID any `json:"id"`
		}
		_ = json.Unmarshal(line, &req)
		res, _ := json.Marshal(map[string]any{
			"jsonrpc": "2.0",
			"id":      req.ID,
			"result": []map[string]any{{
				"address": "t_fast",
				"labels":  map[string]string{"spawn_owner": "supervisor", "spawn_terminal": "f1"},
				"state":   "running",
				"pid":     os.Getpid(),
				"cols":    80,
				"rows":    24,
			}},
		})
		_, _ = conn.Write(append(res, '\n'))
	})
	defer func() {
		close(releaseHang)
		stopHang()
		stopSlow()
		stopFast()
	}()

	disc := NewHerdrDiscoveryIsolated("", dir)
	disc.listTimeout = 250 * time.Millisecond

	ctx, cancel := context.WithTimeout(context.Background(), 450*time.Millisecond)
	defer cancel()
	start := time.Now()
	items, err := disc.ListTerminals(ctx)
	elapsed := time.Since(start)
	if err != nil {
		t.Fatalf("ListTerminals failed: %v", err)
	}
	if elapsed >= 420*time.Millisecond {
		t.Fatalf("ListTerminals took %v, expected concurrent scans to finish < 420ms", elapsed)
	}
	seenNames := map[string]bool{}
	for _, it := range items {
		if it.Name != nil {
			seenNames[*it.Name] = true
		}
	}
	if !seenNames["t_slow"] || !seenNames["t_fast"] {
		t.Fatalf("expected both t_slow and t_fast in inventory despite stalled socket, got %+v", items)
	}
}

func TestHerdrDiscoveryDefaultInterruptHonorsHerdrDefaultWindow(t *testing.T) {
	if got := NewHerdrDiscovery("").interruptCallBudget(proto.BridgeRpcCommand{Method: "terminal.interrupt"}); got != 15*time.Second {
		t.Fatalf("default interruptCallBudget = %v, want 15s", got)
	}

	dir, err := os.MkdirTemp("/tmp", "hint-*")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	_ = os.Chmod(dir, 0o700)

	sock := filepath.Join(dir, "int.sock")
	stop := startCustomMockHerdr(t, sock, func(conn net.Conn, br *bufio.Reader) {
		line, err := br.ReadBytes('\n')
		if err != nil {
			return
		}
		var req struct {
			ID     any            `json:"id"`
			Method string         `json:"method"`
			Params map[string]any `json:"params"`
		}
		_ = json.Unmarshal(line, &req)
		var result any
		switch req.Method {
		case "terminal.get":
			result = map[string]any{
				"address": "t1",
				"labels":  map[string]string{"spawn_owner": "supervisor", "spawn_terminal": "t1"},
				"state":   "running",
				"pid":     os.Getpid(),
			}
		case "terminal.interrupt":
			if _, hasTimeout := req.Params["timeout"]; hasTimeout {
				t.Errorf("default terminal.interrupt unexpectedly sent timeout param: %v", req.Params)
			}
			time.Sleep(90 * time.Millisecond)
			result = map[string]any{"outcome": "interrupted", "key": "C-c"}
		}
		b, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": req.ID, "result": result})
		_, _ = conn.Write(append(b, '\n'))
	})
	defer stop()

	disc := NewHerdrDiscoveryIsolated(sock)
	disc.callLimit = 40 * time.Millisecond
	disc.rpcClientTimeout = 40 * time.Millisecond
	disc.defaultInterruptWait = 150 * time.Millisecond

	res, rpcErr := disc.ExecuteRPC(context.Background(), "t1", proto.BridgeScopeSpawnManagedOnly, proto.BridgeRpcCommand{
		Method: "terminal.interrupt",
	})
	if rpcErr != nil || res == nil || res.Outcome != "interrupted" {
		t.Fatalf("default terminal.interrupt failed under default interrupt window: res=%+v err=%+v", res, rpcErr)
	}
}
