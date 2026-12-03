package proto

import (
	"crypto/ed25519"
	"encoding/json"
	"strings"
	"testing"
)

func TestTerminalBridgeValidateTargetCapAndFrameParity(t *testing.T) {
	if _, ok := CapFor("GET", TerminalBridgePath); !ok {
		t.Fatalf("CapFor rejected GET %s", TerminalBridgePath)
	}
	if _, ok := CapFor("GET", TerminalBridgePath+"?foo=bar"); ok {
		t.Fatalf("CapFor accepted query on %s", TerminalBridgePath)
	}
	if _, ok := CapFor("POST", TerminalBridgePath); ok {
		t.Fatalf("CapFor accepted POST on %s", TerminalBridgePath)
	}

	ws := "/tmp/ws"
	labels := map[string]string{
		"spawn_owner":    "supervisor",
		"spawn_terminal": "t1",
	}
	name := "t1"
	agent := "claude"
	var pid uint32 = 4242
	inv := BridgeFrame{
		Kind: "inventory",
		Inventory: &TerminalInventoryPush{
			Seq: 1,
			Terminals: []NodeTerminalSummary{
				{
					Local:       "t1",
					Name:        &name,
					Origin:      BridgeTerminalOrigin{Kind: "spawn_managed", OwnerSession: "supervisor", TerminalName: "t1", Workspace: &ws},
					State:       BridgeTerminalLiveState{State: "live", PID: &pid},
					Cwd:         "/tmp/ws",
					Title:       "Claude Code",
					Argv:        []string{"claude"},
					Labels:      labels,
					Cols:        120,
					Rows:        40,
					Agent:       &agent,
					AgentStatus: AgentStatusIdle,
					Turn:        7,
					Keep:        true,
				},
			},
		},
	}
	enc, err := inv.Encode()
	if err != nil {
		t.Fatalf("Encode inventory: %v", err)
	}
	s := string(enc)
	if !strings.Contains(s, `"kind":"inventory"`) || !strings.Contains(s, `"state":{"state":"live","pid":4242}`) || !strings.Contains(s, `"agent_status":"idle"`) {
		t.Fatalf("unexpected inventory wire JSON: %s", s)
	}

	after := uint64(7)
	contains := "done"
	waitReq := BridgeFrame{
		Kind: "rpc_req",
		RpcReq: &BridgeRpcRequest{
			ID:    "req-1",
			Local: "t1",
			Scope: BridgeScopeSpawnManagedOnly,
			Command: BridgeRpcCommand{
				Method:         "terminal.wait",
				AfterTurn:      &after,
				OutputContains: &contains,
				WaitMs:         1500,
			},
		},
	}
	waitRaw, err := waitReq.Encode()
	if err != nil {
		t.Fatalf("Encode rpc_req: %v", err)
	}
	if !strings.Contains(string(waitRaw), `"method":"terminal.wait"`) || !strings.Contains(string(waitRaw), `"timeout_ms":1500`) {
		t.Fatalf("unexpected wait JSON: %s", string(waitRaw))
	}
	parsedWait, err := ParseBridgeFrame(waitRaw)
	if err != nil || parsedWait.RpcReq == nil || parsedWait.RpcReq.Command.WaitMs != 1500 {
		t.Fatalf("ParseBridgeFrame rpc_req failed: %+v, err=%v", parsedWait, err)
	}

	// Binary golden vector matching Rust test `[1, 2, 's', '1', 0, 'h', 'i']`.
	bin, err := EncodeBridgeBinaryFrame("s1", WireData, []byte("hi"))
	if err != nil {
		t.Fatalf("EncodeBridgeBinaryFrame: %v", err)
	}
	wantBin := []byte{1, 2, 's', '1', 0, 'h', 'i'}
	if string(bin) != string(wantBin) {
		t.Fatalf("binary mismatch: got %v want %v", bin, wantBin)
	}
	sid, wt, pl, err := DecodeBridgeBinaryFrame(bin)
	if err != nil || sid != "s1" || wt != WireData || string(pl) != "hi" {
		t.Fatalf("DecodeBridgeBinaryFrame: got (%q, %d, %q, %v)", sid, wt, string(pl), err)
	}
}

func TestTerminalBridgeRejectsTraversalFloatsDuplicatesAndVerifies101(t *testing.T) {
	for _, bad := range []string{"orb/t1", "../t1", "a..b", ".hidden", ""} {
		if IsSafeLocalTerminal(bad) {
			t.Fatalf("IsSafeLocalTerminal accepted %q", bad)
		}
	}
	if !IsSafeLocalTerminal("spawn-sup_1.a") {
		t.Fatal("IsSafeLocalTerminal rejected safe name")
	}
	for _, badJSON := range []string{
		`{"kind":"ping","ts_ms":1.5}`,
		`{"kind":"ping","ts_ms":1,"ts_ms":2}`,
		`{"kind":"attach_close","stream_id":"s1","reason":"bad\u0000"}`,
		`{"kind":"rpc_req","id":"r1","local":"t1","scope":"all","command":{"method":"terminal.kill"}}`,
	} {
		if _, err := ParseBridgeFrame([]byte(badJSON)); err == nil {
			t.Fatalf("ParseBridgeFrame accepted bad JSON: %s", badJSON)
		}
	}

	// Non-nil Argv and Labels in inventory even if caller left nil slices.
	inv := BridgeFrame{
		Kind: "inventory",
		Inventory: &TerminalInventoryPush{
			Seq: 2,
			Terminals: []NodeTerminalSummary{
				{
					Local:       "t2",
					Origin:      BridgeTerminalOrigin{Kind: "external"},
					State:       BridgeTerminalLiveState{State: "live"},
					AgentStatus: AgentStatusUnknown,
				},
			},
		},
	}
	rawInv, err := inv.Encode()
	if err != nil {
		t.Fatalf("Encode minimal inventory: %v", err)
	}
	var decoded map[string]any
	_ = json.Unmarshal(rawInv, &decoded)
	s := string(rawInv)
	if strings.Contains(s, `"argv":null`) || strings.Contains(s, `"labels":null`) {
		t.Fatalf("inventory emitted null for argv/labels: %s", s)
	}

	// HTTP 101 signature verification over empty body and Spawn-Server-Time-Ms.
	seed := make([]byte, 32)
	for i := range seed {
		seed[i] = 9
	}
	priv := ed25519.NewKeyFromSeed(seed)
	pub := priv.Public().(ed25519.PublicKey)
	env := Envelope{
		NodeID: strings.Repeat("a", 64),
		BootID: strings.Repeat("b", 32),
		Seq:    42,
	}
	h, err := SignResponse(priv, env, 101, 1700000000123, nil)
	if err != nil {
		t.Fatalf("SignResponse: %v", err)
	}
	h.Set(HeaderServerTimeMs, "1700000000123")
	st, err := VerifyUpgradeResponse(pub, env, 101, h)
	if err != nil || st != 1700000000123 {
		t.Fatalf("VerifyUpgradeResponse failed: st=%d err=%v", st, err)
	}
	h.Set(HeaderServerTimeMs, "1700000000124")
	if _, err := VerifyUpgradeResponse(pub, env, 101, h); err == nil {
		t.Fatal("VerifyUpgradeResponse accepted tampered Spawn-Server-Time-Ms")
	}
}
