package proto_test

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/thinkseek/spawn-node/proto"
)

// TestProbeP6 is Probe P6 (section 14): every public key, node_id, SHA-256
// digest and Ed25519 signature in vectors.json, produced by Fable 5.2's
// pure-Python RFC 8032 generator, must be reproduced byte for byte by Go's
// crypto/ed25519 and crypto/sha256. Every check is a subtest, so a
// mismatch names the exact field, Python's value and Go's value.
func TestProbeP6(t *testing.T) {
	v := loadVectors(t)
	node, primary := seedKey(t, v.NodeSeedHex), seedKey(t, v.PrimarySeedHex)
	nodePub := node.Public().(ed25519.PublicKey)
	primPub := primary.Public().(ed25519.PublicKey)

	eq := func(field, python, gov string) {
		t.Run(field, func(t *testing.T) {
			if python != gov {
				t.Errorf("P6 MISMATCH %s:\n  python (vectors.json): %s\n  go (crypto/ed25519):   %s", field, python, gov)
				return
			}
			t.Logf("P6 ok %-26s %s", field, gov)
		})
	}
	sign := func(priv ed25519.PrivateKey, msg []byte) string { return proto.B64U(ed25519.Sign(priv, msg)) }
	req := func(method, path string, seq, ts uint64, body []byte) []byte {
		return proto.Envelope{Method: method, Path: path, NodeID: v.NodeID, BootID: v.BootID, Seq: seq, TsMs: ts, BodySHA256Hex: proto.SHA256Hex(body)}.SigningInput()
	}

	// Seeds are bytes 00..1f and 20..3f (section 7).
	eq("node_seed_hex", v.NodeSeedHex, hex.EncodeToString(seq32(0)))
	eq("primary_seed_hex", v.PrimarySeedHex, hex.EncodeToString(seq32(32)))
	// Keys and ids.
	eq("node_pubkey_b64u", v.NodePubkeyB64U, proto.B64U(nodePub))
	eq("node_id", v.NodeID, proto.KeyID(nodePub))
	eq("primary_pubkey_b64u", v.PrimaryPubkeyB64U, proto.B64U(primPub))
	eq("primary_key_id", v.PrimaryKeyID, proto.KeyID(primPub))
	eq("boot_id(counter 1)", v.BootID[:16], "0000000000000001")

	// Spec.
	spec := []byte(v.SpecBody)
	eq("spec_sha256", v.SpecSHA256, proto.SHA256Hex(spec))
	eq("spec_sig", v.SpecSig, sign(node, req("POST", "/node/v1/spec", 2, 1795600000500, spec)))

	// Heartbeat request.
	beat := []byte(v.BeatBody)
	eq("beat_bytes", itoa(v.BeatBytes), itoa(len(beat)))
	eq("beat_sha256", v.BeatSHA256, proto.SHA256Hex(beat))
	beatIn := req("POST", "/node/v1/heartbeat", 1, 1795600000000, beat)
	eq("beat_signing_input_sha256", v.BeatSigningInputSHA256, proto.SHA256Hex(beatIn))
	eq("beat_sig", v.BeatSig, sign(node, beatIn))

	// Heartbeat answer, signed by the primary.
	ack := []byte(v.AckBody)
	eq("ack_sha256", v.AckSHA256, proto.SHA256Hex(ack))
	ackIn := proto.RespInput{Status: 200, NodeID: v.NodeID, BootID: v.BootID, Seq: 1, ServerTimeMs: 1795600000120, BodySHA256Hex: proto.SHA256Hex(ack)}
	eq("ack_sig", v.AckSig, sign(primary, ackIn.SigningInput()))

	// Artifact GET, empty body.
	eq("artifact_path", v.ArtifactPath, "/node/v1/artifacts/sha256:"+proto.SHA256Hex([]byte("artifact")))
	eq("empty_sha256", v.EmptySHA256, proto.SHA256Hex(nil))
	eq("empty_sha256(const)", v.EmptySHA256, proto.EmptySHA256Hex)
	eq("artifact_get_sig", v.ArtifactGetSig, sign(node, req("GET", v.ArtifactPath, 3, 1795600005000, nil)))

	// Grant.
	grant := []byte(v.GrantBytes)
	eq("grant_sha256", v.GrantSHA256, proto.SHA256Hex(grant))
	eq("grant_sig", v.GrantSig, sign(primary, proto.GrantSigningInput(grant)))

	// Result: the signed body is the metadata line.
	meta := []byte(v.ResultMeta)
	eq("result_meta_sha256", v.ResultMetaSHA256, proto.SHA256Hex(meta))
	eq("result_sig", v.ResultSig, sign(node, req("POST", resultPath, 4, 1795600300000, meta)))
	eq("result_log_sha256(in meta)", between(v.ResultMeta, `"log_sha256":"`, `"`), proto.SHA256Hex([]byte(resultLog)))

	// tree_sha256_v1 over the materialised tree/ directory.
	tree, err := proto.TreeSHA256V1(filepath.Join(fixtureDir, "tree"), false)
	if err != nil {
		t.Fatal(err)
	}
	eq("tree_sha256_v1", v.TreeSHA256V1, tree)

	// Enrollment token.
	sum := sha256.Sum256([]byte(v.EnrollToken))
	eq("enroll_token_sha256", v.EnrollTokenSHA256, hex.EncodeToString(sum[:]))
	pk := sha256.Sum256(primPub)
	eq("enroll_token", v.EnrollToken, "sne1."+proto.B64U(seqN(64, 32))+"."+proto.B64U(pk[:16]))

	// Every signature also verifies with crypto/ed25519 (not only equal).
	t.Run("signatures_verify", func(t *testing.T) {
		for _, c := range []struct {
			name string
			pub  ed25519.PublicKey
			msg  []byte
			sig  string
		}{
			{"spec_sig", nodePub, req("POST", "/node/v1/spec", 2, 1795600000500, spec), v.SpecSig},
			{"beat_sig", nodePub, beatIn, v.BeatSig},
			{"ack_sig", primPub, ackIn.SigningInput(), v.AckSig},
			{"artifact_get_sig", nodePub, req("GET", v.ArtifactPath, 3, 1795600005000, nil), v.ArtifactGetSig},
			{"grant_sig", primPub, proto.GrantSigningInput(grant), v.GrantSig},
			{"result_sig", nodePub, req("POST", resultPath, 4, 1795600300000, meta), v.ResultSig},
		} {
			sig, err := proto.DecodeB64U(c.sig)
			if err != nil || !ed25519.Verify(c.pub, c.msg, sig) {
				t.Errorf("P6 MISMATCH %s does not verify under crypto/ed25519 (%v)", c.name, err)
			}
		}
	})
}

// TestFixtureRequestsVerify: the fixture requests pass the gateway's checks
// as the node would send them, through proto's own builders.
func TestFixtureRequestsVerify(t *testing.T) {
	v := loadVectors(t)
	node := seedKey(t, v.NodeSeedHex)
	pub := node.Public().(ed25519.PublicKey)
	cases := []struct {
		method, target string
		seq, ts        uint64
		body           []byte
		sig            string
	}{
		{"POST", "/node/v1/heartbeat", 1, 1795600000000, []byte(v.BeatBody), v.BeatSig},
		{"POST", "/node/v1/spec", 2, 1795600000500, []byte(v.SpecBody), v.SpecSig},
		{"GET", v.ArtifactPath, 3, 1795600005000, nil, v.ArtifactGetSig},
		{"POST", resultPath, 4, 1795600300000, append([]byte(v.ResultMeta+"\n"), resultLog...), v.ResultSig},
	}
	for _, c := range cases {
		r, err := proto.NewSignedRequest(node, c.method, c.target, v.NodeID, v.BootID, c.seq, c.ts, c.body)
		if err != nil {
			t.Fatalf("%s %s: %v", c.method, c.target, err)
		}
		if r.Sig != c.sig {
			t.Errorf("%s %s: built signature %s, fixture %s", c.method, c.target, r.Sig, c.sig)
		}
		raw := &proto.RawRequest{Method: c.method, Target: c.target, Header: r.Headers(), Body: c.body}
		if _, err := proto.CheckRequest(raw, pub); err != nil {
			t.Errorf("%s %s: gateway check: %v", c.method, c.target, err)
		}
	}
	b, err := os.ReadFile(filepath.Join(fixtureDir, "artifact.get.txt"))
	if err != nil {
		t.Fatal(err)
	}
	raw, err := proto.ParseRawRequest(b)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := proto.CheckRequest(raw, pub); err != nil {
		t.Errorf("artifact.get.txt: %v", err)
	}
}

// TestHeartbeatFixtureReproduced: proto.Heartbeat builds the fixture's idle
// boot beat byte for byte.
func TestHeartbeatFixtureReproduced(t *testing.T) {
	v := loadVectors(t)
	hb := proto.Heartbeat{
		V: 1, CellID: "c0", State: "idle", SpecSHA256: v.SpecSHA256,
		Capacities:    proto.Pools{{Name: "gate_sandbox", Free: 4, Total: 4}, {Name: "batch_cpu", Free: 160, Total: 160}},
		TmpfsBudgetMB: proto.FreeTotal{Free: 262144, Total: 262144},
		Edge:          proto.EdgeBoot,
	}
	b, err := hb.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(b, []byte(v.BeatBody)) {
		t.Errorf("beat:\n got  %s\n want %s", b, v.BeatBody)
	}
}

func seq32(start byte) []byte { return seqN(start, 32) }

func seqN(start byte, n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = start + byte(i)
	}
	return b
}

func itoa(n int) string { return strconv.Itoa(n) }

func between(s, start, end string) string {
	i := strings.Index(s, start)
	if i < 0 {
		return ""
	}
	s = s[i+len(start):]
	j := strings.Index(s, end)
	if j < 0 {
		return ""
	}
	return s[:j]
}

func TestHeartbeatPowerMarshalAndValidate(t *testing.T) {
	v := loadVectors(t)
	pct := uint8(42)
	mins := uint32(95)
	hb := proto.Heartbeat{
		V: 1, CellID: "c0", State: "idle", SpecSHA256: v.SpecSHA256,
		Capacities:    proto.Pools{{Name: "gate_sandbox", Free: 4, Total: 4}},
		TmpfsBudgetMB: proto.FreeTotal{Free: 1024, Total: 1024},
		Power: &proto.PowerTelemetry{
			OnAC:          false,
			BatteryPct:    &pct,
			Charging:      false,
			RemainingMins: &mins,
		},
		Edge: proto.EdgeTimer,
	}
	raw, err := hb.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := proto.ParseHeartbeat(raw)
	if err != nil {
		t.Fatalf("ParseHeartbeat failed: %v", err)
	}
	if parsed.Power == nil || parsed.Power.OnAC || parsed.Power.Charging ||
		parsed.Power.BatteryPct == nil || *parsed.Power.BatteryPct != 42 ||
		parsed.Power.RemainingMins == nil || *parsed.Power.RemainingMins != 95 {
		t.Fatalf("roundtrip mismatch: %+v", parsed.Power)
	}

	// Desktop / AC-only (`BatteryPct == nil`, `RemainingMins == nil`) serializes explicit nulls inside power object.
	hb.Power = &proto.PowerTelemetry{OnAC: true}
	rawAC, err := hb.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	var acMap map[string]any
	if err := json.Unmarshal(rawAC, &acMap); err != nil {
		t.Fatal(err)
	}
	powMap := acMap["power"].(map[string]any)
	if _, ok := powMap["battery_pct"]; !ok {
		t.Fatalf("expected explicit battery_pct key in %s", rawAC)
	}

	// Boundary maxima pass.
	maxPct := proto.MaxBatteryPct
	maxMins := proto.MaxRemainingMins
	hb.Power = &proto.PowerTelemetry{OnAC: true, BatteryPct: &maxPct, Charging: true, RemainingMins: &maxMins}
	if err := proto.ValidateHeartbeat(hb); err != nil {
		t.Fatalf("max boundary rejected: %v", err)
	}

	// Out-of-bounds rejected.
	badPct := uint8(101)
	hb.Power.BatteryPct = &badPct
	rawBadPct, _ := hb.Marshal()
	if _, err := proto.ParseHeartbeat(rawBadPct); err == nil {
		t.Fatal("expected rejection for battery_pct 101")
	}

	hb.Power.BatteryPct = &maxPct
	badMins := proto.MaxRemainingMins + 1
	hb.Power.RemainingMins = &badMins
	rawBadMins, _ := hb.Marshal()
	if _, err := proto.ParseHeartbeat(rawBadMins); err == nil {
		t.Fatal("expected rejection for remaining_mins > 999_999_999")
	}
}

// Audit 146 P2-6: CapFor only accepts GET /node/v1/artifacts/<exact sha256 digest>.
func TestCapForArtifactDigestExactAudit146(t *testing.T) {
	hexDigest := strings.Repeat("a", 64)
	if capBytes, ok := proto.CapFor("GET", "/node/v1/artifacts/sha256:"+hexDigest); !ok || capBytes != 0 {
		t.Fatalf("CapFor(valid artifact GET) = (%d, %v), want (0, true)", capBytes, ok)
	}
	for _, bad := range []string{
		"/node/v1/artifacts/",
		"/node/v1/artifacts/not-a-digest",
		"/node/v1/artifacts/sha256:abc",
		"/node/v1/artifacts/sha256:" + strings.Repeat("A", 64),
		"/node/v1/artifacts/" + hexDigest,
		"/node/v1/artifacts/sha256:" + hexDigest + "x",
		"/node/v1/artifacts/../registry-manifest",
	} {
		if _, ok := proto.CapFor("GET", bad); ok {
			t.Errorf("CapFor(GET %q) accepted, want rejected", bad)
		}
	}
	for _, good := range []string{"/node/v1/registry-manifest", proto.TerminalBridgePath} {
		if _, ok := proto.CapFor("GET", good); !ok {
			t.Errorf("CapFor(GET %q) rejected, want accepted", good)
		}
	}
}
