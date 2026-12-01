package main

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/thinkseek/spawn-node/identity"
	"github.com/thinkseek/spawn-node/internal/fakegw"
	"github.com/thinkseek/spawn-node/proto"
)

// A crash right after a re-enrollment's commit point (COMMITTED written,
// nothing renamed): `enroll --replace` again with the same, now spent,
// token finishes it on opening the state and reports it recovered,
// exit 0, without a single request to the gateway.
func TestEnrollReplaceCLIRecoversRolledForwardCommit(t *testing.T) {
	seed, _ := hex.DecodeString("202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f")
	primary := ed25519.NewKeyFromSeed(seed)
	gw := fakegw.New(primary)
	first := "sne1.QEFCQ0RFRkdISUpLTE1OT1BRUlNUVVZXWFlaW1xdXl8.JPbtasv-EAnAMNfKVnwzyg"
	second := "sne1." + proto.B64U(bytes.Repeat([]byte{7}, 32)) + ".JPbtasv-EAnAMNfKVnwzyg" // same primary
	gw.AddToken(first, "n252")
	gw.AddToken(second, "n252")
	var requests atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		gw.ServeHTTP(w, r)
	}))
	defer srv.Close()
	root := t.TempDir()
	enrollCLI := func(token string, replace bool) (int, string) {
		args := []string{"enroll", "--gateway", srv.URL, "--token-file", "-", "--name", "n252", "--root", root}
		if replace {
			args = append(args, "--replace")
		}
		var out, errb bytes.Buffer
		code := run(args, strings.NewReader(token+"\n"), &out, &errb)
		return code, out.String() + errb.String()
	}
	if code, out := enrollCLI(first, false); code != exitOK {
		t.Fatalf("enroll: %d %s", code, out)
	}
	gw.OnEnroll = func(fakegw.Reply) fakegw.Reply {
		return fakegw.Reply{Status: 502, Body: []byte(`{"error":"lost"}`), Unsigned: true}
	}
	if code, out := enrollCLI(second, true); code == exitOK {
		t.Fatalf("a lost answer enrolled: %s", out)
	}
	gw.OnEnroll = nil
	seen := gw.Seen()
	accepted := seen[len(seen)-1].Env.NodeID
	pending := filepath.Join(root, "state", identity.ReplaceDir)
	for name, data := range map[string]string{
		identity.PrimaryPubFile: proto.B64U(primary.Public().(ed25519.PublicKey)) + "\n",
		identity.CommittedFile:  "1\n",
	} {
		if err := identity.WriteFileDurable(filepath.Join(pending, name), []byte(data), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	before := requests.Load()
	code, out := enrollCLI(second, true)
	if code != exitOK || !strings.Contains(out, "re-enrollment recovered") || !strings.Contains(out, accepted) {
		t.Fatalf("exit %d: %s; want recovered %s", code, out, accepted)
	}
	if n := requests.Load() - before; n != 0 {
		t.Fatalf("%d requests to the gateway, want none", n)
	}
	if _, err := os.Lstat(pending); !os.IsNotExist(err) {
		t.Fatalf("staging left: %v", err)
	}
}
