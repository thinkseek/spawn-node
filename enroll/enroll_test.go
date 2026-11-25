package enroll_test

import (
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/thinkseek/spawn-node/enroll"
	"github.com/thinkseek/spawn-node/identity"
	"github.com/thinkseek/spawn-node/internal/fakegw"
	"github.com/thinkseek/spawn-node/internal/transport"
)

const fixtureDir = "../testdata/node-protocol-v1"

// The fixture primary (seed 20..3f) and the fixture token pinned to it.
func fixturePrimary(t *testing.T) (ed25519.PrivateKey, string) {
	t.Helper()
	var v struct {
		PrimarySeedHex string `json:"primary_seed_hex"`
		EnrollToken    string `json:"enroll_token"`
	}
	b, err := os.ReadFile(filepath.Join(fixtureDir, "vectors.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(b, &v); err != nil {
		t.Fatal(err)
	}
	seed, _ := hex.DecodeString(v.PrimarySeedHex)
	return ed25519.NewKeyFromSeed(seed), v.EnrollToken
}

type env struct {
	gw    *fakegw.Gateway
	state *identity.State
	cfg   enroll.Config
}

func setup(t *testing.T) *env {
	t.Helper()
	primary, token := fixturePrimary(t)
	gw := fakegw.New(primary)
	gw.AddToken(token, "n252")
	srv := httptest.NewServer(gw)
	t.Cleanup(srv.Close)
	g, err := transport.ParseGateway(srv.URL, srv.Client())
	if err != nil {
		t.Fatal(err)
	}
	st, err := identity.Open(filepath.Join(t.TempDir(), "state"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	tok, err := enroll.ReadToken(filepath.Join(fixtureDir, "enroll.token.txt"), nil)
	if err != nil {
		t.Fatal(err)
	}
	spec, err := enroll.DefaultSpec("n252", "c0")
	if err != nil {
		t.Fatal(err)
	}
	return &env{gw, st, enroll.Config{Gateway: g, Token: tok, State: st, Spec: spec}}
}

func TestEnrollPinsPrimaryThroughToken(t *testing.T) {
	e := setup(t)
	res, err := enroll.Enroll(context.Background(), e.cfg)
	if err != nil {
		t.Fatal(err)
	}
	primary, _ := fixturePrimary(t)
	got, err := e.state.PrimaryPub()
	if err != nil || !got.Equal(primary.Public()) {
		t.Fatalf("primary.pub: %v", err)
	}
	if res.PrimaryKeyID != "24f6ed6acbfe1009c030d7ca567c33ca4830911498236b5561a6c82abec5de28" || res.Name != "n252" {
		t.Fatalf("result %+v", res)
	}
	seen := e.gw.Seen()
	if len(seen) != 1 || seen[0].Env.Seq != 0 || seen[0].Env.Path != "/node/v1/enroll" {
		t.Fatalf("seen %+v", seen)
	}
	if !strings.Contains(string(seen[0].Body), `"spec":`+string(e.cfg.Spec)+`}`) {
		t.Fatalf("spec not carried verbatim: %s", seen[0].Body)
	}
	if v := e.gw.Violations(); len(v) != 0 {
		t.Fatalf("violations: %v", v)
	}
	if _, err := enroll.Enroll(context.Background(), e.cfg); err != enroll.ErrAlreadyEnrolled {
		t.Fatalf("second enroll: %v", err)
	}
	if b, _ := os.ReadFile(filepath.Join(e.state.Dir, enroll.SpecFile)); string(b) != string(e.cfg.Spec) {
		t.Fatal("spec.json not kept")
	}
}

func TestEnrollRefusesSubstitutedPrimary(t *testing.T) {
	e := setup(t)
	_, other, _ := ed25519.GenerateKey(nil)
	e.gw.Primary = other // a proxy answering with its own key, correctly self-signed
	if _, err := enroll.Enroll(context.Background(), e.cfg); err == nil || !strings.Contains(err.Error(), "pin") {
		t.Fatalf("substituted key: %v", err)
	}
	if e.state.HasPrimary() {
		t.Fatal("a substituted key was pinned")
	}
}

func TestEnrollRefusesUnsignedOrForgedAnswer(t *testing.T) {
	for name, rewrite := range map[string]func(fakegw.Reply) fakegw.Reply{
		"unsigned": func(r fakegw.Reply) fakegw.Reply { r.Unsigned = true; return r },
		"forged": func(r fakegw.Reply) fakegw.Reply {
			_, k, _ := ed25519.GenerateKey(nil)
			r.SignWith = k
			return r
		},
	} {
		t.Run(name, func(t *testing.T) {
			e := setup(t)
			e.gw.OnEnroll = rewrite
			if _, err := enroll.Enroll(context.Background(), e.cfg); err == nil {
				t.Fatal("accepted")
			}
			if e.state.HasPrimary() {
				t.Fatal("pinned")
			}
		})
	}
}

func TestEnrollTokenIsOneTime(t *testing.T) {
	e := setup(t)
	if _, err := enroll.Enroll(context.Background(), e.cfg); err != nil {
		t.Fatal(err)
	}
	st2, err := identity.Open(filepath.Join(t.TempDir(), "state"))
	if err != nil {
		t.Fatal(err)
	}
	defer st2.Close()
	c := e.cfg
	c.State = st2
	if _, err := enroll.Enroll(context.Background(), c); err == nil {
		t.Fatal("token reused")
	}
	if st2.HasPrimary() {
		t.Fatal("pinned on a reused token")
	}
}

func TestTokenParsing(t *testing.T) {
	tok, err := enroll.ReadToken("-", strings.NewReader("sne1.QEFCQ0RFRkdISUpLTE1OT1BRUlNUVVZXWFlaW1xdXl8.JPbtasv-EAnAMNfKVnwzyg\n"))
	if err != nil {
		t.Fatal(err)
	}
	if hex.EncodeToString(tok.PinPrefix[:]) != "24f6ed6acbfe1009c030d7ca567c33ca" {
		t.Fatalf("prefix %x", tok.PinPrefix)
	}
	for _, bad := range []string{
		"", "sne2.QEFCQ0RFRkdISUpLTE1OT1BRUlNUVVZXWFlaW1xdXl8.JPbtasv-EAnAMNfKVnwzyg",
		"sne1.QEFCQ0RFRkdISUpLTE1OT1BRUlNUVVZXWFlaW1xdXl8=.JPbtasv-EAnAMNfKVnwzyg",
		"sne1.QEFC.JPbtasv-EAnAMNfKVnwzyg",
		"sne1.QEFCQ0RFRkdISUpLTE1OT1BRUlNUVVZXWFlaW1xdXl8.JPbtasv+EAnAMNfKVnwzyg",
		"sne1.QEFCQ0RFRkdISUpLTE1OT1BRUlNUVVZXWFlaW1xdXl8.JPbtasv-EAnAMNfKVnwzyg.x",
	} {
		if _, err := enroll.ParseToken(bad); err == nil {
			t.Errorf("ParseToken(%q) accepted", bad)
		}
	}
	if _, err := transport.ParseGateway("http://example.com", nil); err == nil {
		t.Error("plain http to a non-loopback host accepted")
	}
	if _, err := transport.ParseGateway("https://spawn-gw.fclaude.work/x", nil); err != nil {
		t.Errorf("https with prefix: %v", err)
	}
}
