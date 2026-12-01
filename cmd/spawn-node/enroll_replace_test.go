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

// A re-enrollment whose commit stops past its commit point (COMMITTED
// written, the live spec.json not replaceable): `enroll --replace` again
// with the same, now spent, token finishes it on opening the state and
// reports it recovered, exit 0, without a single request to the gateway,
// and does so again on every rerun. A fresh token is a new re-enrollment.
func TestEnrollReplaceCLIRecoversRolledForwardCommit(t *testing.T) {
	seed, _ := hex.DecodeString("202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f")
	gw := fakegw.New(ed25519.NewKeyFromSeed(seed))
	pin := ".JPbtasv-EAnAMNfKVnwzyg" // the fixture primary
	first := "sne1.QEFCQ0RFRkdISUpLTE1OT1BRUlNUVVZXWFlaW1xdXl8" + pin
	second := "sne1." + proto.B64U(bytes.Repeat([]byte{7}, 32)) + pin
	third := "sne1." + proto.B64U(bytes.Repeat([]byte{9}, 32)) + pin
	for _, tok := range []string{first, second, third} {
		gw.AddToken(tok, "n252")
	}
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
	// Block the live spec.json so the commit stops after COMMITTED.
	live := filepath.Join(root, "state", identity.SpecFile)
	os.Remove(live)
	if err := os.MkdirAll(filepath.Join(live, "blocker"), 0o700); err != nil {
		t.Fatal(err)
	}
	if code, out := enrollCLI(second, true); code == exitOK || !strings.Contains(out, "do NOT remove") {
		t.Fatalf("blocked commit: exit %d %s", code, out)
	}
	if _, err := os.Lstat(filepath.Join(root, "state", identity.ReplaceDir, identity.CommittedFile)); err != nil {
		t.Fatalf("setup: no commit marker: %v", err)
	}
	os.RemoveAll(live)
	seen := gw.Seen()
	accepted := seen[len(seen)-1].Env.NodeID

	before := requests.Load()
	for range 2 {
		code, out := enrollCLI(second, true)
		if code != exitOK || !strings.Contains(out, "re-enrollment recovered") || !strings.Contains(out, accepted) {
			t.Fatalf("exit %d: %s; want recovered %s", code, out, accepted)
		}
	}
	if n := requests.Load() - before; n != 0 {
		t.Fatalf("%d requests to the gateway, want none", n)
	}
	if _, err := os.Lstat(filepath.Join(root, "state", identity.ReplaceDir)); !os.IsNotExist(err) {
		t.Fatalf("staging left: %v", err)
	}

	code, out := enrollCLI(third, true)
	if code != exitOK || strings.Contains(out, "recovered") || requests.Load() == before {
		t.Fatalf("fresh token: exit %d %s, want a new enrollment sent", code, out)
	}
	if seen := gw.Seen(); seen[len(seen)-1].Env.NodeID == accepted {
		t.Fatal("fresh token did not enroll a new key")
	}
}
