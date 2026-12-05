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

func TestTerminalBridgeCarriersControlModesAndWireInput(t *testing.T) {
	var rogueCarrier BridgeAgentCarrier
	if err := json.Unmarshal([]byte(`{"kind":"herdr_terminal","rogue":1}`), &rogueCarrier); err == nil {
		t.Fatal("accepted unknown field on herdr_terminal carrier")
	}
	var rogueMode BridgeAgentControlMode
	if err := json.Unmarshal([]byte(`{"mode":"full_pty","rogue":1}`), &rogueMode); err == nil {
		t.Fatal("accepted unknown field on full_pty mode")
	}

	target := "hostcc:0.0"
	link := "https://app.t3.codes/threads/1"
	sid := "550e8400-e29b-41d4-a716-446655440000"
	cwd := "/Users/flora/repo"
	cmdName := "claude.exe"
	zeroRoots := 0
	sBytes := uint64(4096)
	sMtime := int64(1700000000000)
	tmux := NodeTerminalSummary{
		Local:       "tmux-abc-p4",
		Origin:      BridgeTerminalOrigin{Kind: "external"},
		Carrier:     BridgeAgentCarrier{Kind: "tmux_pane", PaneID: "%4", Target: &target},
		ControlMode: BridgeAgentControlMode{Mode: "observe_with_ttyd", TargetKind: "tmux_attach"},
		State:       BridgeTerminalLiveState{State: "live"},
		AgentStatus: AgentStatusWorking,
		Session: &BridgeSessionAttachment{
			Path:            "/Users/flora/.claude/projects/-Users-flora-repo/550e8400-e29b-41d4-a716-446655440000.jsonl",
			Format:          "claude_jsonl",
			Method:          "process_env_and_cwd",
			Confidence:      "matched_metadata",
			NativeSessionID: &sid,
			Cwd:             &cwd,
		},
		Telemetry: &BridgeTerminalTelemetry{
			ProcessCount:    2,
			ChildCount:      1,
			TotalRSSKiB:     123456,
			ActiveCommand:   &cmdName,
			DiscoveryStatus: BridgeSessionDiscoveryStatus{Status: "attached", Method: "process_env_and_cwd", Confidence: "matched_metadata"},
			SessionBytes:    &sBytes,
			SessionMtimeMs:  &sMtime,
		},
	}
	t3 := NodeTerminalSummary{
		Local:       "t3-th1",
		Origin:      BridgeTerminalOrigin{Kind: "external"},
		Carrier:     BridgeAgentCarrier{Kind: "t3_thread", ThreadID: "th1", Link: &link},
		ControlMode: BridgeAgentControlMode{Mode: "observe_only"},
		State:       BridgeTerminalLiveState{State: "live"},
		AgentStatus: AgentStatusIdle,
		Telemetry: &BridgeTerminalTelemetry{
			ProcessCount:    1,
			DiscoveryStatus: BridgeSessionDiscoveryStatus{Status: "remote_terminal_unscanned"},
		},
	}
	bare := NodeTerminalSummary{
		Local:       "proc-claude-12",
		Origin:      BridgeTerminalOrigin{Kind: "external"},
		Carrier:     BridgeAgentCarrier{Kind: "bare_process"},
		ControlMode: BridgeAgentControlMode{Mode: "observe_only"},
		State:       BridgeTerminalLiveState{State: "live"},
		AgentStatus: AgentStatusIdle,
		Telemetry: &BridgeTerminalTelemetry{
			ProcessCount:    1,
			DiscoveryStatus: BridgeSessionDiscoveryStatus{Status: "no_matching_session_file", ScannedRoots: &zeroRoots},
		},
	}
	ctr := NodeTerminalSummary{
		Local:       "ctr-docker-12",
		Origin:      BridgeTerminalOrigin{Kind: "external"},
		Carrier:     BridgeAgentCarrier{Kind: "container_process", Runtime: "docker", Container: "dev"},
		ControlMode: BridgeAgentControlMode{Mode: "observe_only"},
		State:       BridgeTerminalLiveState{State: "live"},
		AgentStatus: AgentStatusIdle,
	}

	inv := BridgeFrame{
		Kind:      "inventory",
		Inventory: &TerminalInventoryPush{Seq: 9, Terminals: []NodeTerminalSummary{tmux, t3, bare, ctr}},
	}
	raw, err := inv.Encode()
	if err != nil {
		t.Fatalf("Encode multi-carrier inventory: %v", err)
	}
	if !strings.Contains(string(raw), `"discovery_status":{"status":"attached","method":"process_env_and_cwd","confidence":"matched_metadata"}`) {
		t.Fatalf("expected tagged discovery_status JSON in encoded inventory: %s", string(raw))
	}
	parsed, err := ParseBridgeFrame(raw)
	if err != nil || len(parsed.Inventory.Terminals) != 4 {
		t.Fatalf("ParseBridgeFrame multi-carrier failed: %v", err)
	}

	badPair := tmux
	badPair.ControlMode = BridgeAgentControlMode{Mode: "full_pty"}
	if err := badPair.Validate(); err == nil {
		t.Fatal("expected incompatible carrier/mode error")
	}

	openInteractive := BridgeFrame{
		Kind:       "attach_open",
		AttachOpen: &BridgeAttachOpen{StreamID: "att1", Local: "tmux-abc-p4", Scope: BridgeScopeAll, Cols: 80, Rows: 24, Interactive: true},
	}
	rawOpen, err := openInteractive.Encode()
	if err != nil {
		t.Fatalf("Encode attach_open interactive: %v", err)
	}
	parsedOpen, err := ParseBridgeFrame(rawOpen)
	if err != nil || !parsedOpen.AttachOpen.Interactive {
		t.Fatalf("ParseBridgeFrame attach_open interactive failed: %+v err=%v", parsedOpen, err)
	}

	binIn, err := EncodeBridgeBinaryFrame("att1", WireInput, []byte("ls\n"))
	if err != nil {
		t.Fatalf("EncodeBridgeBinaryFrame WireInput: %v", err)
	}
	sid, wt, pl, err := DecodeBridgeBinaryFrame(binIn)
	if err != nil || sid != "att1" || wt != WireInput || string(pl) != "ls\n" {
		t.Fatalf("DecodeBridgeBinaryFrame WireInput mismatch: %q %d %q %v", sid, wt, pl, err)
	}
	if _, err := EncodeBridgeBinaryFrame("att1", WireInput, nil); err == nil {
		t.Fatal("expected error for empty WireInput")
	}
}
