package proto_test

import (
	"crypto/ed25519"
	"encoding/json"
	"strings"
	"testing"

	"github.com/thinkseek/spawn-node/proto"
)

// tmpfs_budget_mb on the wire is 0 <= free <= total <= MaxTmpfsBudgetMB
// (whose bytes, mb << 20, fit int64).
func TestHeartbeatTmpfsBudgetBounds(t *testing.T) {
	for _, tc := range []struct {
		ft proto.FreeTotal
		ok bool
	}{
		{proto.FreeTotal{Free: 0, Total: 0}, true},
		{proto.FreeTotal{Free: 0, Total: 16384}, true},
		{proto.FreeTotal{Free: 16384, Total: 16384}, true},
		{proto.FreeTotal{Free: proto.MaxTmpfsBudgetMB, Total: proto.MaxTmpfsBudgetMB}, true},
		{proto.FreeTotal{Free: 0, Total: proto.MaxTmpfsBudgetMB + 1}, false},
		{proto.FreeTotal{Free: -1, Total: 16384}, false},
		{proto.FreeTotal{Free: 16385, Total: 16384}, false},
		{proto.FreeTotal{Free: 0, Total: -1}, false},
		{proto.FreeTotal{Free: 0, Total: proto.MaxWireSize + 1}, false},
	} {
		hb := buildBeat(t)
		hb.TmpfsBudgetMB = tc.ft
		if err := proto.ValidateHeartbeat(hb); (err == nil) != tc.ok {
			t.Errorf("%+v: ValidateHeartbeat = %v, want ok %v", tc.ft, err, tc.ok)
		}
		raw, err := hb.Marshal()
		if err != nil {
			t.Fatal(err)
		}
		if _, err := proto.ParseHeartbeat(raw); (err == nil) != tc.ok {
			t.Errorf("%+v: ParseHeartbeat = %v, want ok %v", tc.ft, err, tc.ok)
		}
	}
}

func TestHeartbeatCapacityBounds(t *testing.T) {
	for _, tc := range []struct {
		pool proto.Pool
		ok   bool
	}{
		{proto.Pool{Name: "gate_sandbox", Free: 0, Total: 0}, true},
		{proto.Pool{Name: "gate_sandbox", Free: 2, Total: 4}, true},
		{proto.Pool{Name: "gate_sandbox", Free: -1, Total: 0}, false},
		{proto.Pool{Name: "gate_sandbox", Free: 0, Total: -1}, false},
		{proto.Pool{Name: "gate_sandbox", Free: 5, Total: 4}, false},
	} {
		hb := buildBeat(t)
		hb.Capacities = proto.Pools{tc.pool}
		if err := proto.ValidateHeartbeat(hb); (err == nil) != tc.ok {
			t.Errorf("%+v: ValidateHeartbeat = %v, want ok %v", tc.pool, err, tc.ok)
		}
	}
}

func TestMaxTmpfsBudgetBytesFitInt64(t *testing.T) {
	if proto.MaxTmpfsBudgetMB != 1<<43-1 || proto.MaxTmpfsBudgetMB > proto.MaxWireSize {
		t.Fatalf("MaxTmpfsBudgetMB = %d", int64(proto.MaxTmpfsBudgetMB))
	}
	if b := int64(proto.MaxTmpfsBudgetMB) << 20; b <= 0 || b>>20 != proto.MaxTmpfsBudgetMB {
		t.Fatalf("MaxTmpfsBudgetMB << 20 overflows: %d", b)
	}
}

// A grant's costs are 0 to MaxWireSize, tmpfs_mb at most MaxTmpfsBudgetMB.
func TestVerifyGrantBoundsCosts(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(nil)
	nodeID := strings.Repeat("ab", 32)
	const now = 1_000_000
	sign := func(cost map[string]int64) proto.SignedGrant {
		raw, err := json.Marshal(proto.Grant{V: 1, JobID: "gate-cost-bounds-01", LeaseEpoch: 1, NodeID: nodeID,
			Kind: proto.JobKindGate, ExpiresMs: now + 30000, Attempt: 1, Cost: cost, TimeoutS: 60})
		if err != nil {
			t.Fatal(err)
		}
		return proto.SignedGrant{Grant: proto.B64U(raw), Sig: proto.B64U(ed25519.Sign(priv, proto.GrantSigningInput(raw)))}
	}
	for _, tc := range []struct {
		cost map[string]int64
		ok   bool
	}{
		{map[string]int64{"gate_sandbox": 1, "tmpfs_mb": 20480}, true},
		{map[string]int64{"gate_sandbox": 0}, true},
		{map[string]int64{"tmpfs_mb": proto.MaxTmpfsBudgetMB}, true},
		{map[string]int64{"gate_sandbox": proto.MaxWireSize}, true},
		{map[string]int64{"gate_sandbox": -1}, false},
		{map[string]int64{"tmpfs_mb": -20480}, false},
		{map[string]int64{"tmpfs_mb": proto.MaxTmpfsBudgetMB + 1}, false},
	} {
		if _, _, err := proto.VerifyGrant(pub, sign(tc.cost), nodeID, now); (err == nil) != tc.ok {
			t.Errorf("cost %v: %v, want ok %v", tc.cost, err, tc.ok)
		}
	}
}
