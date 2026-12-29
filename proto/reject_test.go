package proto_test

import (
	"bytes"
	"crypto/ed25519"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/thinkseek/spawn-node/proto"
)

// TestRejectFixturesRefused: every reject/*.txt is refused by the gateway's
// checks, although each carries a signature valid over its own bytes.
func TestRejectFixturesRefused(t *testing.T) {
	v := loadVectors(t)
	pub := seedKey(t, v.NodeSeedHex).Public().(ed25519.PublicKey)
	files, _ := filepath.Glob(filepath.Join(fixtureDir, "reject", "*.txt"))
	if len(files) < 9 {
		t.Fatalf("%d reject fixtures, want at least 9", len(files))
	}
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		raw, err := proto.ParseRawRequest(b)
		if err != nil {
			t.Fatalf("%s: %v", f, err)
		}
		_, err = proto.CheckRequest(raw, pub)
		if err == nil {
			t.Errorf("%s: accepted, want refused", filepath.Base(f))
			continue
		}
		t.Logf("%-24s refused: %v", filepath.Base(f), err)
	}
}

// TestRejectFixturesNeverProduced: the node's request builder, given each
// reject fixture's inputs, either refuses or emits different bytes.
func TestRejectFixturesNeverProduced(t *testing.T) {
	v := loadVectors(t)
	node := seedKey(t, v.NodeSeedHex)
	files, _ := filepath.Glob(filepath.Join(fixtureDir, "reject", "*.txt"))
	for _, f := range files {
		b, _ := os.ReadFile(f)
		raw, err := proto.ParseRawRequest(b)
		if err != nil {
			t.Fatal(err)
		}
		seq, _ := proto.ParseDecimal(strings.TrimLeft(raw.Header.Get(proto.HeaderNodeSeq), "0"))
		ts, _ := proto.ParseDecimal(raw.Header.Get(proto.HeaderNodeTs))
		r, err := proto.NewSignedRequest(node, raw.Method, raw.Target, v.NodeID, v.BootID, seq, ts, raw.Body)
		if err != nil {
			continue // the builder refuses: never produced
		}
		emitted := renderRawRequest(&proto.RawRequest{Method: raw.Method, Target: raw.Target, Header: r.Headers(), Body: r.Body})
		if bytes.Equal(emitted, b) {
			t.Errorf("%s: the node's builder produced the reject fixture", filepath.Base(f))
		}
	}
	// IsRejectShape is what every test's fake gateway asserts on each
	// request; it must flag every fixture too.
	for _, f := range files {
		b, _ := os.ReadFile(f)
		raw, _ := proto.ParseRawRequest(b)
		if _, err := proto.CheckRequest(raw, node.Public().(ed25519.PublicKey)); err == nil {
			t.Errorf("%s passes CheckRequest", f)
		}
	}
}

func TestStrictValidators(t *testing.T) {
	for _, s := range []string{"0", "1", "9007199254740991"} {
		if _, err := proto.ParseDecimal(s); err != nil {
			t.Errorf("ParseDecimal(%q): %v", s, err)
		}
	}
	for _, s := range []string{"", "01", "+1", "-1", " 1", "1 ", "9007199254740992", "1e3", "0x1"} {
		if _, err := proto.ParseDecimal(s); err == nil {
			t.Errorf("ParseDecimal(%q) accepted", s)
		}
	}
	for _, s := range []string{`{"a":1}`, `{"a":[1,-2,{"b":null}],"c":"é"}`, `{"n":9007199254740991}`} {
		if err := proto.ValidateJSON([]byte(s)); err != nil {
			t.Errorf("ValidateJSON(%s): %v", s, err)
		}
	}
	for _, s := range []string{`{"a":1,"a":2}`, `{"a":1.0}`, `{"a":1e2}`, `{"a":9007199254740992}`, "\xef\xbb\xbf{}", "{\"a\":\"\xff\"}", `{} {}`, `{"a":{"b":1,"b":1}}`} {
		if err := proto.ValidateJSON([]byte(s)); err == nil {
			t.Errorf("ValidateJSON(%q) accepted", s)
		}
	}
	for _, s := range []string{"/node/v1/heartbeat", "/node/v1/artifacts/sha256:ab", "/node/v1/x?a=b&c=d"} {
		if err := proto.ValidateTarget(s); err != nil {
			t.Errorf("ValidateTarget(%q): %v", s, err)
		}
	}
	for _, s := range []string{"/node/v1/", "/node/v1/a%20", "/node/v1//a", "/node/v1/a/../b", "/node/v1/./a", "/node/v1/a/..", "/node/v2/a", "/node/v1/a b", "/node/v1/a?b=%41", "/node/v1/a?b=c/d", "/node/v1/" + strings.Repeat("a", 221)} {
		if err := proto.ValidateTarget(s); err == nil {
			t.Errorf("ValidateTarget(%q) accepted", s)
		}
	}
	if _, err := proto.DecodeB64U("AA=="); err == nil {
		t.Error("padded base64 accepted")
	}
	if _, err := proto.DecodeB64U("A+/A"); err == nil {
		t.Error("standard-alphabet base64 accepted")
	}
	v := loadVectors(t)
	for _, badPower := range []string{
		`{"on_ac":false,"battery_pct":101,"charging":false,"remaining_mins":10}`,
		`{"on_ac":false,"battery_pct":-1,"charging":false,"remaining_mins":10}`,
		`{"on_ac":false,"battery_pct":50,"charging":false,"remaining_mins":1000000000}`,
		`{"on_ac":false,"battery_pct":50.5,"charging":false,"remaining_mins":10}`,
	} {
		body := []byte(`{"v":1,"cell_id":"c0","state":"idle","spec_sha256":"` + v.SpecSHA256 + `","capacities":{"gate_sandbox":{"free":4,"total":4}},"tmpfs_budget_mb":{"free":1,"total":1},"leases":[],"lease_results_pending":[],"warm_bases":[],"power":` + badPower + `,"edge":"timer"}`)
		if _, err := proto.ParseHeartbeat(body); err == nil {
			t.Errorf("ParseHeartbeat accepted invalid power %s", badPower)
		}
	}
}
