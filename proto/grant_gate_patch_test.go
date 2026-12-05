package proto_test

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/thinkseek/spawn-node/proto"
)

// TestGateGrantImpactedCratesEnvAlignsWithGateEnv is the 2026-12-05 N252
// hotfix regression: the Spawn control plane sends
// SPAWN_GATE_IMPACTED_CRATES in gate grants (rsi/backlog impacted-crate
// list), and the node rejected every such grant with
// "grant: env names SPAWN_GATE_IMPACTED_CRATES, which is not in GATE_ENV",
// refusing gate dispatches every 5 s. The name must be in AllowedGrantEnv.
func TestGateGrantImpactedCratesEnvAlignsWithGateEnv(t *testing.T) {
	found := false
	for _, name := range proto.AllowedGrantEnv {
		if name == "SPAWN_GATE_IMPACTED_CRATES" {
			found = true
		}
	}
	if !found {
		t.Fatal("SPAWN_GATE_IMPACTED_CRATES missing from proto.AllowedGrantEnv")
	}

	// A realistic impacted-crates list (many crate names, comma separated,
	// several KiB) must pass gate env validation and the kind dispatch.
	crates := make([]string, 0, 256)
	for i := 0; i < 256; i++ {
		crates = append(crates, "crate-name-"+strings.Repeat("x", 12)+"-"+strconv.Itoa(i))
	}
	env := map[string]string{
		"LANG":                       "C.UTF-8",
		"SPAWN_GATE_JOBS":            "8",
		"SPAWN_GATE_IMPACTED_CRATES": strings.Join(crates, ","),
	}
	if err := proto.CheckGrantEnv(env); err != nil {
		t.Fatalf("CheckGrantEnv with SPAWN_GATE_IMPACTED_CRATES: %v", err)
	}
	if err := proto.CheckGrantEnvForKind(proto.JobKindGate, env); err != nil {
		t.Fatalf("CheckGrantEnvForKind(gate) with impacted crates: %v", err)
	}

	// The allowlist is still fail-closed for unknown names.
	if err := proto.CheckGrantEnv(map[string]string{"SPAWN_GATE_UNKNOWN_NEW_VAR": "1"}); err == nil {
		t.Fatal("unknown gate env must still be rejected")
	}
}

// TestMaxGrantBytesLongBrief verifies the cap was raised to 32 KiB and that
// a grant shaped like the N252 Objective-4 brief (~6.4 KiB brief inside a
// grant whose total JSON crossed the old 8 KiB cap) now verifies, while a
// genuinely over-cap grant is still rejected.
func TestMaxGrantBytesLongBrief(t *testing.T) {
	if proto.MaxGrantBytes != 32*1024 {
		t.Fatalf("MaxGrantBytes = %d, want 32768", proto.MaxGrantBytes)
	}

	primPub, primPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	nodePub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	nodeID := proto.KeyID(nodePub)
	nowMs := uint64(time.Now().UnixMilli())

	signGrant := func(g proto.Grant) proto.SignedGrant {
		raw, err := json.Marshal(g)
		if err != nil {
			t.Fatal(err)
		}
		sig := ed25519.Sign(primPriv, proto.GrantSigningInput(raw))
		return proto.SignedGrant{Grant: proto.B64U(raw), Sig: proto.B64U(sig)}
	}

	base := proto.Grant{
		V:          1,
		JobID:      "gate-0123456789abcdef",
		LeaseEpoch: 7,
		NodeID:     nodeID,
		Kind:       proto.JobKindGate,
		ExpiresMs:  nowMs + 60000,
		Attempt:    1,
		Cost:       map[string]int64{"gate_sandbox": 1},
		TimeoutS:   3600,
	}

	// ~10 KiB grant: above the old 8 KiB cap, below the new 32 KiB cap.
	// The long value rides the now-allowed impacted-crates env (the same
	// production path that carried the Objective-4 brief pressure).
	medium := base
	medium.Env = map[string]string{
		"LANG":                       "C.UTF-8",
		"SPAWN_GATE_IMPACTED_CRATES": strings.Repeat("a", 10*1024),
	}
	mediumRaw, _ := json.Marshal(medium)
	if len(mediumRaw) <= 8*1024 {
		t.Fatalf("test setup: medium grant only %d bytes; need > 8 KiB", len(mediumRaw))
	}
	if len(mediumRaw) > proto.MaxGrantBytes {
		t.Fatalf("test setup: medium grant %d exceeds new cap", len(mediumRaw))
	}
	if _, _, err := proto.VerifyGrant(primPub, signGrant(medium), nodeID, nowMs); err != nil {
		t.Fatalf("VerifyGrant medium (%d bytes, was rejected at old 8 KiB cap): %v", len(mediumRaw), err)
	}

	// ~40 KiB grant: still over the new cap and must be refused before
	// signature verification.
	large := base
	large.Env = map[string]string{
		"LANG":                       "C.UTF-8",
		"SPAWN_GATE_IMPACTED_CRATES": strings.Repeat("b", 40*1024),
	}
	largeRaw, _ := json.Marshal(large)
	if len(largeRaw) <= proto.MaxGrantBytes {
		t.Fatalf("test setup: large grant only %d bytes", len(largeRaw))
	}
	_, _, err = proto.VerifyGrant(primPub, signGrant(large), nodeID, nowMs)
	if err == nil || !strings.Contains(err.Error(), "over 32 KiB") {
		t.Fatalf("VerifyGrant over-cap = %v, want 'over 32 KiB' error", err)
	}
}
