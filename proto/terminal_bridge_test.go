package proto

import (
	"crypto/ed25519"
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"testing"
	"unicode/utf8"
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
	if got := SanitizeActivity("\x1b[32m运行中\x1b[0m \x1b]0;title\x07ok"); got != "运行中 ok" {
		t.Fatalf("SanitizeActivity ANSI = %q, want %q", got, "运行中 ok")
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

func TestScreenPreviewSanitizeAndWire(t *testing.T) {
	if got := SanitizeScreenPreview(""); got != nil {
		t.Fatalf("empty input = %v, want nil", got)
	}
	if got := SanitizeScreenPreview("   \n────────\n━━━\n═══\n╌╌╌\n---===___***···\n╭───╮\n"); got != nil {
		t.Fatalf("divider/blank input = %v, want nil", got)
	}

	raw := strings.Join([]string{
		"L1", "L2", "L3", "L4",
		"──────────",
		"\x1b[32mL5\x1b[0m   ",
		"\x1b]0;win-title\x07  L6\tindented\x00\x07  ",
		"\x1b]777;note\x1b\\L7\r",
		"--- a/foo.go",
		"─ running ─",
		"L10",
		"L11",
		strings.Repeat("中", 120),
	}, "\n")
	got := SanitizeScreenPreview(raw)
	want := []string{
		"L5",
		"  L6 indented",
		"L7",
		"--- a/foo.go",
		"─ running ─",
		"L10",
		"L11",
		strings.Repeat("中", MaxScreenPreviewLineChars),
	}
	if !slices.Equal(got, want) {
		t.Fatalf("SanitizeScreenPreview = %#v, want %#v", got, want)
	}
	if !utf8.ValidString(got[len(got)-1]) || len([]rune(got[len(got)-1])) != MaxScreenPreviewLineChars {
		t.Fatalf("last line invalid or wrong rune len: %d", len([]rune(got[len(got)-1])))
	}

	inv, err := EncodeInventoryFrame(2, []NodeTerminalSummary{
		{
			Local: "t1", Origin: TerminalOrigin{Kind: "external"}, State: TerminalLiveState{State: "live"},
			ScreenPreview: []string{"\x1b[31mhi\x00\x1b[0m  ", "────", strings.Repeat("a", 120)},
		},
		{
			Local: "t2", Origin: TerminalOrigin{Kind: "external"}, State: TerminalLiveState{State: "live"},
			ScreenPreview: []string{"   ", "───"},
		},
		{
			Local: "t3", Origin: TerminalOrigin{Kind: "external"}, State: TerminalLiveState{State: "live"},
		},
	})
	if err != nil {
		t.Fatalf("EncodeInventoryFrame: %v", err)
	}
	var rawObj struct {
		Terminals []map[string]any `json:"terminals"`
	}
	if err := json.Unmarshal(inv, &rawObj); err != nil {
		t.Fatal(err)
	}
	if _, ok := rawObj.Terminals[0]["screen_preview"]; !ok {
		t.Fatalf("t1 missing screen_preview: %s", inv)
	}
	for _, idx := range []int{1, 2} {
		if _, ok := rawObj.Terminals[idx]["screen_preview"]; ok {
			t.Fatalf("t%d should omit empty screen_preview: %s", idx+1, inv)
		}
	}
	var dec struct{ Terminals []NodeTerminalSummary }
	if err := json.Unmarshal(inv, &dec); err != nil {
		t.Fatal(err)
	}
	wantWire := []string{"hi", strings.Repeat("a", MaxScreenPreviewLineChars)}
	if !slices.Equal(dec.Terminals[0].ScreenPreview, wantWire) {
		t.Fatalf("decoded screen_preview = %#v, want %#v", dec.Terminals[0].ScreenPreview, wantWire)
	}
}

func TestRespondAnswerValueAndAgentPhaseWire(t *testing.T) {
	// Untyped string and []string wire parity with Rust RespondAnswerValue.
	raw := `{"method":"terminal.respond","request_id":"req-1","answers":{"q_single":"yes","q_multi":["alpha","beta"]}}`
	var cmd BridgeRpcCommand
	if err := json.Unmarshal([]byte(raw), &cmd); err != nil {
		t.Fatalf("unmarshal respond_request: %v", err)
	}
	if cmd.Answers["q_single"].IsMulti() || cmd.Answers["q_single"].Single() != "yes" {
		t.Fatalf("q_single = %+v, want single 'yes'", cmd.Answers["q_single"])
	}
	if !cmd.Answers["q_multi"].IsMulti() || !slices.Equal(cmd.Answers["q_multi"].Multi(), []string{"alpha", "beta"}) {
		t.Fatalf("q_multi = %+v, want multi [alpha beta]", cmd.Answers["q_multi"])
	}
	reEnc, err := json.Marshal(cmd)
	if err != nil {
		t.Fatalf("marshal respond_request: %v", err)
	}
	if !strings.Contains(string(reEnc), `"q_single":"yes"`) || !strings.Contains(string(reEnc), `"q_multi":["alpha","beta"]`) {
		t.Fatalf("re-encoded JSON mismatch: %s", reEnc)
	}
	for _, bad := range []string{`{"answers":{"q":123}}`, `{"answers":{"q":null}}`, `{"answers":{"q":{}}}`} {
		var tmp BridgeRpcCommand
		if json.Unmarshal([]byte(bad), &tmp) == nil {
			t.Fatalf("expected unmarshal error for %s", bad)
		}
	}

	// Validation bounds parity with Rust (<=32 items, <=4096 runes, zero NUL).
	if err := ValidateRespondAnswers(map[string]RespondAnswerValue{
		"ok_items": MultiAnswer(slices.Repeat([]string{"x"}, MaxRespondAnswerItems)),
		"ok_chars": SingleAnswer(strings.Repeat("a", MaxRespondAnswerChars)),
	}); err != nil {
		t.Fatalf("valid boundary answers failed: %v", err)
	}
	for name, bad := range map[string]map[string]RespondAnswerValue{
		"too_many_items": {"q": MultiAnswer(slices.Repeat([]string{"x"}, MaxRespondAnswerItems+1))},
		"too_many_chars": {"q": SingleAnswer(strings.Repeat("a", MaxRespondAnswerChars+1))},
		"multi_chars":    {"q": MultiAnswer([]string{strings.Repeat("a", MaxRespondAnswerChars/2+1), strings.Repeat("b", MaxRespondAnswerChars/2)})},
		"nul_key":        {"bad\x00k": SingleAnswer("ok")},
		"nul_single":     {"q": SingleAnswer("a\x00b")},
		"nul_multi":      {"q": MultiAnswer([]string{"ok", "bad\x00"})},
	} {
		if err := ValidateRespondAnswers(bad); err == nil {
			t.Errorf("%s: expected validation error", name)
		}
	}

	// AgentPhase wire round-trip, invalid phase drop, and legacy status derivation.
	inv, err := EncodeInventoryFrame(9, []NodeTerminalSummary{
		{Local: "t1", Origin: TerminalOrigin{Kind: "external"}, State: TerminalLiveState{State: "live"}, AgentPhase: "waiting_approval"},
		{Local: "t2", Origin: TerminalOrigin{Kind: "external"}, State: TerminalLiveState{State: "live"}, AgentPhase: "bogus_phase"},
	})
	if err != nil {
		t.Fatalf("EncodeInventoryFrame: %v", err)
	}
	var dec struct{ Terminals []NodeTerminalSummary }
	if err := json.Unmarshal(inv, &dec); err != nil {
		t.Fatal(err)
	}
	if dec.Terminals[0].AgentPhase != "waiting_approval" || dec.Terminals[0].AgentStatus != "blocked" {
		t.Fatalf("t1 = %+v, want waiting_approval/blocked", dec.Terminals[0])
	}
	if dec.Terminals[1].AgentPhase != "" || dec.Terminals[1].AgentStatus != "unknown" {
		t.Fatalf("t2 = %+v, want empty phase + unknown status", dec.Terminals[1])
	}
}
