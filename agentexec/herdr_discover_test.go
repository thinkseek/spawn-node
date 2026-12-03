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
	"testing"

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
					writeJSON(map[string]any{"terminal": "t1", "ended": false, "reason": "output", "status": "idle", "turn": 5})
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

	// External terminal refused under SpawnManagedOnly.
	if _, rpcErr := disc.Snapshot(ctx, "ext1", proto.BridgeScopeSpawnManagedOnly); rpcErr == nil || rpcErr.Status != 403 {
		t.Fatalf("expected 403 for external snapshot, got %+v", rpcErr)
	}

	// Live styled snapshot over framed observe=true.
	snap, rpcErr := disc.Snapshot(ctx, "t1", proto.BridgeScopeSpawnManagedOnly)
	if rpcErr != nil || snap.RawVT == nil || !strings.Contains(*snap.RawVT, "styled") {
		t.Fatalf("Snapshot failed: snap=%+v rpcErr=%+v", snap, rpcErr)
	}

	// All 4 RPC commands translate ms -> float64(s) locally over UDS.
	wt := uint64(1500)
	onlyIf := "idle"
	sendRes, rpcErr := disc.ExecuteRPC(ctx, "t1", proto.BridgeScopeSpawnManagedOnly, proto.BridgeRpcCommand{
		Method:        "terminal.send",
		Text:          "hi",
		Force:         false,
		OnlyIf:        &onlyIf,
		WaitTimeoutMs: &wt,
	})
	if rpcErr != nil || sendRes.Turn != 3 || sendRes.Started == nil || !*sendRes.Started {
		t.Fatalf("terminal.send failed: %+v err=%+v", sendRes, rpcErr)
	}
	keysRes, rpcErr := disc.ExecuteRPC(ctx, "t1", proto.BridgeScopeSpawnManagedOnly, proto.BridgeRpcCommand{
		Method: "terminal.keys",
		Keys:   []string{"Enter"},
	})
	if rpcErr != nil || keysRes.Turn != 4 {
		t.Fatalf("terminal.keys failed: %+v err=%+v", keysRes, rpcErr)
	}
	intMs := uint64(500)
	intRes, rpcErr := disc.ExecuteRPC(ctx, "t1", proto.BridgeScopeSpawnManagedOnly, proto.BridgeRpcCommand{
		Method:             "terminal.interrupt",
		InterruptTimeoutMs: &intMs,
	})
	if rpcErr != nil || intRes.Outcome != "stopped" {
		t.Fatalf("terminal.interrupt failed: %+v err=%+v", intRes, rpcErr)
	}
	needle := "READY"
	waitRes, rpcErr := disc.ExecuteRPC(ctx, "t1", proto.BridgeScopeSpawnManagedOnly, proto.BridgeRpcCommand{
		Method:         "terminal.wait",
		OutputContains: &needle,
		WaitMs:         2500,
	})
	if rpcErr != nil || waitRes.Reason != "output" || waitRes.Turn != 5 {
		t.Fatalf("terminal.wait failed: %+v err=%+v", waitRes, rpcErr)
	}

	// Open live observe stream -> expect RESIZE + DATA + CREDIT -> CLOSE.
	obs, resizeNotify, rpcErr := disc.OpenObserveAttach(ctx, "t1", proto.BridgeScopeAll, 80, 24)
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
	for _, c := range *calls {
		if c.Method == "terminal.attach" {
			if ob, _ := c.Params["observe"].(bool); ob {
				sawObserveAttach = true
			}
		}
		if c.Method == "terminal.wait" {
			if c.Params["timeout"] != 2.5 || c.Params["output"] != "READY" {
				t.Fatalf("terminal.wait params mismatch: %+v", c.Params)
			}
		}
	}
	if !sawObserveAttach {
		t.Fatal("expected observe: true in terminal.attach params")
	}
}
