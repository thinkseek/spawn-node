package proto_test

import (
	"bytes"
	"encoding/json"
	"reflect"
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
