package proto_test

import (
	"bytes"
	"strings"
	"testing"

	"github.com/thinkseek/spawn-node/proto"
)

func TestValidBuildSHA(t *testing.T) {
	for s, want := range map[string]bool{
		"":                      false,
		"abc123":                false, // 6: too short
		"abc1234":               true,  // 7: shortest abbreviation
		strings.Repeat("a", 40): true,
		strings.Repeat("0", 64): true,
		strings.Repeat("f", 65): false,
		"ABC1234":               false, // upper case refused
		"abc123g":               false,
		"abc 123":               false,
	} {
		if got := proto.ValidBuildSHA(s); got != want {
			t.Errorf("ValidBuildSHA(%q) = %v, want %v", s, got, want)
		}
	}
}

func TestValidNodeVersion(t *testing.T) {
	for s, want := range map[string]bool{
		"":                      true, // omitted
		"0.1.0":                 true,
		"v1.2.3-rc.1+g1a2b3c4":  true,
		" ~!":                   true,
		strings.Repeat("x", 64): true,
		strings.Repeat("x", 65): false,
		"0.1.0\n":               false,
		"0.1.0\t":               false,
		"\x7f":                  false,
		"0.1.0-é":               false,
	} {
		if got := proto.ValidNodeVersion(s); got != want {
			t.Errorf("ValidNodeVersion(%q) = %v, want %v", s, got, want)
		}
	}
}

func buildBeat(t *testing.T) proto.Heartbeat {
	t.Helper()
	v := loadVectors(t)
	return proto.Heartbeat{
		V: 1, CellID: "c0", State: "idle", SpecSHA256: v.SpecSHA256,
		Capacities:    proto.Pools{{Name: "gate_sandbox", Free: 4, Total: 4}},
		TmpfsBudgetMB: proto.FreeTotal{Free: 1024, Total: 1024},
		Edge:          proto.EdgeTimer,
	}
}

func TestHeartbeatBuildFieldsOmittedWhenEmpty(t *testing.T) {
	raw, err := buildBeat(t).Marshal()
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(raw, []byte("build_sha")) || bytes.Contains(raw, []byte("node_version")) {
		t.Fatalf("empty build fields serialized: %s", raw)
	}
	if _, err := proto.ParseHeartbeat(raw); err != nil {
		t.Fatalf("legacy beat refused: %v", err)
	}
}

func TestHeartbeatBuildFieldsRoundTrip(t *testing.T) {
	hb := buildBeat(t)
	hb.BuildSHA = "0123456789abcdef0123456789abcdef01234567"
	hb.NodeVersion = "0.1.0"
	raw, err := hb.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.HasSuffix(raw, []byte(`"edge":"timer","build_sha":"0123456789abcdef0123456789abcdef01234567","node_version":"0.1.0"}`)) {
		t.Fatalf("unexpected encoding: %s", raw)
	}
	got, err := proto.ParseHeartbeat(raw)
	if err != nil {
		t.Fatalf("ParseHeartbeat: %v", err)
	}
	if got.BuildSHA != hb.BuildSHA || got.NodeVersion != hb.NodeVersion {
		t.Fatalf("round trip: %+v", got)
	}
}

func TestHeartbeatBuildFieldsRefused(t *testing.T) {
	for name, mut := range map[string]func(*proto.Heartbeat){
		"short sha":       func(h *proto.Heartbeat) { h.BuildSHA = "abc12" },
		"upper sha":       func(h *proto.Heartbeat) { h.BuildSHA = "ABCDEF0123" },
		"long sha":        func(h *proto.Heartbeat) { h.BuildSHA = strings.Repeat("a", 65) },
		"non-hex sha":     func(h *proto.Heartbeat) { h.BuildSHA = "xyz1234" },
		"control version": func(h *proto.Heartbeat) { h.NodeVersion = "0.1\x00" },
		"long version":    func(h *proto.Heartbeat) { h.NodeVersion = strings.Repeat("1", 65) },
		"non-ascii":       func(h *proto.Heartbeat) { h.NodeVersion = "veré" },
	} {
		t.Run(name, func(t *testing.T) {
			hb := buildBeat(t)
			mut(&hb)
			if err := proto.ValidateHeartbeat(hb); err == nil {
				t.Fatal("ValidateHeartbeat accepted an invalid build field")
			}
			raw, err := hb.Marshal()
			if err != nil {
				t.Fatal(err)
			}
			if _, err := proto.ParseHeartbeat(raw); err == nil {
				t.Fatal("ParseHeartbeat accepted an invalid build field")
			}
		})
	}
}
