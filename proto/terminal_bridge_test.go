package proto

import (
	"crypto/ed25519"
	"encoding/json"
	"net/http"
	"testing"
)

func TestTerminalBridgeBinaryAndUpgrade(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	req, err := NewSignedRequest(priv, http.MethodGet, TerminalBridgePath,
		SHA256Hex(pub),
		"0123456789abcdef0123456789abcdef", 7, 1795600000000, nil)
	if err != nil {
		t.Fatal(err)
	}
	secKey := "dGhlIHNhbXBsZSBub25jZQ=="
	st := uint64(1795600000555)
	sig, err := (RespInput{
		Status: http.StatusSwitchingProtocols, NodeID: req.Envelope.NodeID,
		BootID: req.Envelope.BootID, Seq: req.Envelope.Seq, ServerTimeMs: st, BodySHA256Hex: EmptySHA256Hex,
	}).Sign(priv)
	if err != nil {
		t.Fatal(err)
	}
	hdr := http.Header{}
	hdr.Set("Upgrade", "websocket")
	hdr.Set("Connection", "keep-alive, Upgrade")
	hdr.Set("Sec-WebSocket-Accept", WSAcceptKey(secKey))
	hdr.Set("Sec-WebSocket-Protocol", BridgeWSSubprotocol)
	hdr.Set(HeaderPrimaryKey, KeyID(pub))
	hdr.Set(HeaderPrimarySig, sig)
	hdr.Set(HeaderServerTimeMs, "1795600000555")
	gotTs, err := VerifyBridgeUpgrade(pub, req.Envelope, http.StatusSwitchingProtocols, hdr, secKey)
	if err != nil || gotTs != st {
		t.Fatalf("VerifyBridgeUpgrade = (%d, %v), want %d", gotTs, err, st)
	}
	hdr.Set("Sec-WebSocket-Protocol", "wrong.v1")
	if _, err := VerifyBridgeUpgrade(pub, req.Envelope, http.StatusSwitchingProtocols, hdr, secKey); err == nil {
		t.Fatal("expected protocol mismatch error")
	}

	raw, err := EncodeBridgeBinaryFrame("st_1", WireData, []byte("hello-vt"))
	if err != nil {
		t.Fatal(err)
	}
	sid, wt, pl, err := DecodeBridgeBinaryFrame(raw)
	if err != nil || sid != "st_1" || wt != WireData || string(pl) != "hello-vt" {
		t.Fatalf("binary roundtrip = (%q, %d, %q, %v)", sid, wt, pl, err)
	}
	if _, err := EncodeBridgeBinaryFrame("../bad", WireData, nil); err == nil {
		t.Fatal("expected unsafe stream_id rejection")
	}
}

func TestTerminalBridgeExactWireJSON(t *testing.T) {
	pid := uint32(42)
	code := 0
	invRaw, err := EncodeInventoryFrame(3, []NodeTerminalSummary{
		{
			Local: "t1", Origin: TerminalOrigin{Kind: "spawn_managed", OwnerSession: "s1", TerminalName: "main"},
			State: TerminalLiveState{State: "live", PID: &pid}, AgentStatus: "",
		},
		{
			Local: "t2", Origin: TerminalOrigin{Kind: "external"},
			State: TerminalLiveState{State: "exited", Cause: &ExitCause{Kind: "code", Code: &code}},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(invRaw, &m); err != nil {
		t.Fatal(err)
	}
	terms := m["terminals"].([]any)
	t1 := terms[0].(map[string]any)
	t1State := t1["state"].(map[string]any)
	if _, hasCause := t1State["cause"]; hasCause {
		t.Fatalf("live state must not serialize cause: %s", invRaw)
	}
	t2State := terms[1].(map[string]any)["state"].(map[string]any)
	if _, hasPID := t2State["pid"]; hasPID {
		t.Fatalf("exited state must not serialize pid: %s", invRaw)
	}
}

func TestCurrentActivityAndGuardianBeatWire(t *testing.T) {
	rawAct, longAct := "  运行:\x00\x1b 测", "运行: "+string(make([]byte, 0))+
		"abcdefghijklmnopqrstuvwxyz0123456789abcdefghijklmnopqrstuvwxyz0123456789abcdefghijklmnopqrstuvwxyz0123456789abcdefghijklmnopqrstuvwxyz"
	inv, err := EncodeInventoryFrame(1, []NodeTerminalSummary{
		{Local: "t1", Origin: TerminalOrigin{Kind: "external"}, State: TerminalLiveState{State: "live"}, CurrentActivity: &rawAct},
		{Local: "t2", Origin: TerminalOrigin{Kind: "external"}, State: TerminalLiveState{State: "live"}, CurrentActivity: &longAct},
	})
	var dec struct{ Terminals []NodeTerminalSummary }
	if err != nil || json.Unmarshal(inv, &dec) != nil {
		t.Fatalf("inventory encode/decode err=%v", err)
	}
	if got := *dec.Terminals[0].CurrentActivity; got != "运行: 测" {
		t.Fatalf("sanitized activity = %q, want %q", got, "运行: 测")
	}
	if n := len([]rune(*dec.Terminals[1].CurrentActivity)); n != MaxGuardianActivityChars {
		t.Fatalf("truncated rune count = %d, want %d", n, MaxGuardianActivityChars)
	}
	pid := uint32(777)
	valid := &GuardianBeat{Enabled: true, State: GuardianStateLive, AgentID: "agent_guardian_n1", SessionID: "session_guardian_n1", TerminalLocal: "t1", Engine: "claude", Model: "opus", PID: &pid, Restarts: 1, Activity: "待命", UpdatedAtMs: 1795600000000}
	if err := ValidateGuardian(valid); err != nil {
		t.Fatalf("ValidateGuardian(valid): %v", err)
	}
	for _, bad := range []*GuardianBeat{
		{Enabled: true, State: "bogus"},
		{Enabled: true, State: GuardianStateLive, TerminalLocal: "bad/slash"},
		{Enabled: true, State: GuardianStateLive, Activity: "a\x00b"},
		{Enabled: true, State: GuardianStateLive, UpdatedAtMs: -1},
	} {
		if ValidateGuardian(bad) == nil {
			t.Fatalf("expected ValidateGuardian(%+v) error", bad)
		}
	}
	if GuardianRPCLocal != "_guardian" || IsSafeLocalTerminal(GuardianRPCLocal) {
		t.Fatalf("GuardianRPCLocal=%q must remain outside IsSafeLocalTerminal", GuardianRPCLocal)
	}
}
