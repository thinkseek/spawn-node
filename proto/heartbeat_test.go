package proto_test

import (
	"bytes"
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	"github.com/thinkseek/spawn-node/proto"
)

const tcHex = "e0076ff19ecf8c98659784ca06346e84dbf2007f4be5e9eba61f8bb04a8085ec"

func TestGateToolchainBeatAndAckWireRoundTrip(t *testing.T) {
	// Omit when nil.
	raw, err := buildBeat(t).Marshal()
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(raw, []byte("gate_toolchain")) {
		t.Fatalf("nil GateToolchain must be omitted: %s", raw)
	}
	ackRaw, err := json.Marshal(proto.Ack{V: 1, ServerTimeMs: 123})
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(ackRaw, []byte("gate_toolchain")) {
		t.Fatalf("nil Ack.GateToolchain must be omitted: %s", ackRaw)
	}

	// Heartbeat round-trip with GateToolchainBeat + UnreadyGateToolchainUnhealthy.
	hb := buildBeat(t)
	hb.State = "draining"
	hb.UnreadyReasons = []proto.UnreadyReason{proto.UnreadyGateToolchainUnhealthy}
	hb.GateToolchain = &proto.GateToolchainBeat{
		Version:     "v1-20261216",
		SHA256:      tcHex,
		State:       proto.GateToolchainStateFailed,
		Seq:         7,
		ProbeSHA256: tcHex,
		Reason:      proto.GateToolchainReasonDriftDetected,
		Attempts:    2,
	}
	raw, err = hb.Marshal()
	if err != nil {
		t.Fatalf("Marshal: %v", err)
	}
	got, err := proto.ParseHeartbeat(raw)
	if err != nil {
		t.Fatalf("ParseHeartbeat: %v\n%s", err, raw)
	}
	if !reflect.DeepEqual(got.GateToolchain, hb.GateToolchain) || !reflect.DeepEqual(got.UnreadyReasons, hb.UnreadyReasons) {
		t.Fatalf("round trip mismatch: got %+v unready=%v", got.GateToolchain, got.UnreadyReasons)
	}

	// Ack round-trip with GateToolchainOffer.
	ack := proto.Ack{
		V: 1, ServerTimeMs: 999,
		GateToolchain: &proto.GateToolchainOffer{
			Seq: 3, Version: "v2-20261216", URL: "https://cdn.example.test/tc.tar.gz", SHA256: tcHex, Size: 123456,
		},
	}
	ackBytes, err := json.Marshal(ack)
	if err != nil {
		t.Fatal(err)
	}
	var gotAck proto.Ack
	if err := json.Unmarshal(ackBytes, &gotAck); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(gotAck.GateToolchain, ack.GateToolchain) {
		t.Fatalf("Ack.GateToolchain mismatch: got %+v want %+v", gotAck.GateToolchain, ack.GateToolchain)
	}
	if err := proto.ValidateGateToolchainOffer(gotAck.GateToolchain); err != nil {
		t.Fatalf("ValidateGateToolchainOffer valid failed: %v", err)
	}
}

func TestGateToolchainValidationRefusesInvalid(t *testing.T) {
	baseBeat := func() *proto.GateToolchainBeat {
		return &proto.GateToolchainBeat{Version: "v1", SHA256: tcHex, State: proto.GateToolchainStateReady, Seq: 1, Attempts: 0}
	}
	for name, mut := range map[string]func(*proto.GateToolchainBeat){
		"bad_state":        func(b *proto.GateToolchainBeat) { b.State = "unknown" },
		"bad_reason":       func(b *proto.GateToolchainBeat) { b.Reason = "oops" },
		"failed_no_reason": func(b *proto.GateToolchainBeat) { b.State = proto.GateToolchainStateFailed; b.Reason = "" },
		"bad_version":      func(b *proto.GateToolchainBeat) { b.Version = "../escape" },
		"bad_sha":          func(b *proto.GateToolchainBeat) { b.SHA256 = "nothex" },
		"seq_overflow":     func(b *proto.GateToolchainBeat) { b.Seq = uint64(proto.MaxWireSize) + 1 },
	} {
		b := baseBeat()
		mut(b)
		if err := proto.ValidateGateToolchainBeat(b); err == nil {
			t.Errorf("beat %s: expected validation error", name)
		}
	}

	baseOffer := func() *proto.GateToolchainOffer {
		return &proto.GateToolchainOffer{Seq: 1, Version: "v1", URL: "https://example.test/tc.tar.gz", SHA256: tcHex, Size: 1024}
	}
	for name, mut := range map[string]func(*proto.GateToolchainOffer){
		"zero_seq":   func(o *proto.GateToolchainOffer) { o.Seq = 0 },
		"dotdot_ver": func(o *proto.GateToolchainOffer) { o.Version = ".." },
		"bad_scheme": func(o *proto.GateToolchainOffer) { o.URL = "file:///etc/passwd" },
		"bad_sha":    func(o *proto.GateToolchainOffer) { o.SHA256 = "abcd" },
		"neg_size":   func(o *proto.GateToolchainOffer) { o.Size = -1 },
		"huge_size":  func(o *proto.GateToolchainOffer) { o.Size = proto.MaxGateToolchainSize + 1 },
	} {
		o := baseOffer()
		mut(o)
		if err := proto.ValidateGateToolchainOffer(o); err == nil {
			t.Errorf("offer %s: expected validation error", name)
		}
	}
}

func TestGuardianBeatFailoverWireValidation(t *testing.T) {
	hb := buildBeat(t)
	hb.Guardian = &proto.GuardianBeat{
		Enabled: true, State: proto.GuardianStateLive, Mode: proto.GuardianModeResident,
		Engine: "agy", Model: "gemini-helium-low", PrimaryEngine: "claude", PrimaryModel: "model_a",
		Fallback: true, FallbackReason: proto.GuardianFallbackReasonRateLimited, Switches: 1,
		PoolSize: 3, HealthyCandidates: 2, Candidates: []string{"claude/model_a", "agy/gemini-helium-low"}, LastError: "rate limited",
		ScreenPreview: &[]string{"❯ ready"},
	}
	raw, err := hb.Marshal()
	if err != nil {
		t.Fatalf("Marshal: %v", err)
	}
	if got, err := proto.ParseHeartbeat(raw); err != nil || !reflect.DeepEqual(got.Guardian, hb.Guardian) {
		t.Fatalf("round-trip err=%v got=%+v want=%+v", err, got.Guardian, hb.Guardian)
	}
	full := []string{strings.Repeat("a", proto.MaxScreenPreviewLineChars)}
	hb.Guardian.ScreenPreview = &full
	raw96, err := hb.Marshal()
	if err != nil {
		t.Fatalf("96-rune screen_preview marshal: %v", err)
	}
	if _, err := proto.ParseHeartbeat(raw96); err != nil {
		t.Fatalf("96-rune screen_preview should pass: %v", err)
	}
	empty := []string{}
	hb.Guardian.ScreenPreview = &empty
	rawEmpty, err := hb.Marshal()
	if err != nil {
		t.Fatalf("empty screen_preview marshal: %v", err)
	}
	if !bytes.Contains(rawEmpty, []byte(`"screen_preview":[]`)) {
		t.Fatalf("empty screen_preview must serialize as []: %s", rawEmpty)
	}
	if got, err := proto.ParseHeartbeat(rawEmpty); err != nil || got.Guardian == nil || got.Guardian.ScreenPreview == nil || len(*got.Guardian.ScreenPreview) != 0 {
		t.Fatalf("empty screen_preview round-trip failed: err=%v g=%+v", err, got.Guardian)
	}
	hb.Guardian.ScreenPreview = &[]string{"❯ ready"}
	for name, mut := range map[string]func(*proto.GuardianBeat){
		"bad_mode":          func(g *proto.GuardianBeat) { g.Mode = "always" },
		"bad_reason":        func(g *proto.GuardianBeat) { g.FallbackReason = "timeout" },
		"reason_no_fb":      func(g *proto.GuardianBeat) { g.Fallback, g.State = false, proto.GuardianStateLive },
		"healthy_gt_pool":   func(g *proto.GuardianBeat) { g.HealthyCandidates = 4 },
		"pool_overflow":     func(g *proto.GuardianBeat) { g.PoolSize, g.HealthyCandidates = 17, 1 },
		"too_many_cands":    func(g *proto.GuardianBeat) { g.Candidates = make([]string, 9) },
		"ctrl_in_cand":      func(g *proto.GuardianBeat) { g.Candidates = []string{"a\nb"} },
		"last_error_gt_256": func(g *proto.GuardianBeat) { g.LastError = string(bytes.Repeat([]byte("x"), 257)) },
		"too_many_preview": func(g *proto.GuardianBeat) {
			lines := make([]string, proto.MaxScreenPreviewLines+1)
			g.ScreenPreview = &lines
		},
		"long_preview_line": func(g *proto.GuardianBeat) {
			lines := []string{strings.Repeat("x", proto.MaxScreenPreviewLineChars+1)}
			g.ScreenPreview = &lines
		},
		"nul_preview_line": func(g *proto.GuardianBeat) {
			lines := []string{"ok\x00bad"}
			g.ScreenPreview = &lines
		},
	} {
		g := *hb.Guardian
		g.Candidates = append([]string(nil), hb.Guardian.Candidates...)
		mut(&g)
		if err := proto.ValidateGuardian(&g); err == nil {
			t.Errorf("%s: expected error", name)
		}
	}
	if err := proto.ValidateGuardian(&proto.GuardianBeat{Enabled: true, State: proto.GuardianStateStandby, Mode: proto.GuardianModeOnDemand}); err != nil {
		t.Fatalf("standby invalid: %v", err)
	}
}
