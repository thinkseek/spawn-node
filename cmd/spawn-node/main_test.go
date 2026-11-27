package main

import (
	"bytes"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"crypto/ed25519"
	"encoding/hex"

	"github.com/thinkseek/spawn-node/internal/buildinfo"
	"github.com/thinkseek/spawn-node/internal/fakegw"
	"github.com/thinkseek/spawn-node/proto"
)

func TestEnrollRefusesTokenArgument(t *testing.T) {
	for _, a := range [][]string{
		{"enroll", "--gateway", "https://x", "--token", "sne1.a.b"},
		{"enroll", "--gateway", "https://x", "--token=sne1.a.b"},
		{"enroll", "-token=sne1.a.b"},
	} {
		var out, errb bytes.Buffer
		if code := run(a, nil, &out, &errb); code != exitUsage || !strings.Contains(errb.String(), "never taken as an argument") {
			t.Errorf("%v: code %d, %q", a, code, errb.String())
		}
	}
}

func TestEnrollFromStdinEndToEnd(t *testing.T) {
	seed, _ := hex.DecodeString("202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f")
	gw := fakegw.New(ed25519.NewKeyFromSeed(seed))
	token := "sne1.QEFCQ0RFRkdISUpLTE1OT1BRUlNUVVZXWFlaW1xdXl8.JPbtasv-EAnAMNfKVnwzyg"
	gw.AddToken(token, "n252")
	srv := httptest.NewServer(gw)
	defer srv.Close()
	root := t.TempDir()
	var out, errb bytes.Buffer
	code := run([]string{"enroll", "--gateway", srv.URL, "--token-file", "-", "--name", "n252", "--root", root},
		strings.NewReader(token+"\n"), &out, &errb)
	if code != exitOK {
		t.Fatalf("code %d: %s", code, errb.String())
	}
	if strings.Contains(out.String()+errb.String(), "QEFCQ0RF") {
		t.Fatal("the token was printed")
	}
	for _, f := range []string{"node.key", "primary.pub", "boot_counter", "spec.json"} {
		fi, err := os.Stat(filepath.Join(root, "state", f))
		if err != nil || fi.Mode().Perm() != 0o600 {
			t.Errorf("%s: %v %v", f, fi, err)
		}
	}
}

func TestRunExitsOnRevokedAfterEnroll(t *testing.T) {
	seed, _ := hex.DecodeString("202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f")
	gw := fakegw.New(ed25519.NewKeyFromSeed(seed))
	token := "sne1.QEFCQ0RFRkdISUpLTE1OT1BRUlNUVVZXWFlaW1xdXl8.JPbtasv-EAnAMNfKVnwzyg"
	gw.AddToken(token, "n252")
	beats := 0
	gw.OnBeat = func(env proto.Envelope, hb proto.Heartbeat, raw []byte) fakegw.Reply {
		beats++
		if beats == 1 {
			if env.BootID[:16] != "0000000000000002" || hb.Edge != "boot" {
				t.Errorf("first beat: boot %s edge %s", env.BootID, hb.Edge)
			}
			return gw.Ack(proto.Ack{NextBeatMs: 1000, LeaseTTLS: 90})
		}
		return gw.Refusal(401, "revoked")
	}
	srv := httptest.NewServer(gw)
	defer srv.Close()
	root := t.TempDir()
	var out, errb bytes.Buffer
	if code := run([]string{"enroll", "--gateway", srv.URL, "--token-file", "-", "--name", "n252", "--root", root},
		strings.NewReader(token), &out, &errb); code != exitOK {
		t.Fatalf("enroll: %d %s", code, errb.String())
	}
	if code := run([]string{"run", "--gateway", srv.URL, "--root", root}, nil, &out, &errb); code != 78 {
		t.Fatalf("run: exit %d, want 78\n%s", code, errb.String())
	}
	if v := gw.Violations(); len(v) != 0 {
		t.Fatal(v)
	}
}

func TestVersionPrintsVersionAndBuildSHA(t *testing.T) {
	var out, errb bytes.Buffer
	if code := run([]string{"version"}, nil, &out, &errb); code != exitOK {
		t.Fatalf("version: code %d, %q", code, errb.String())
	}
	f := strings.Fields(out.String())
	if len(f) < 2 || f[0] != "spawn-node" || f[1] != buildinfo.Version {
		t.Fatalf("version output %q", out.String())
	}
	if len(f) == 3 && !proto.ValidBuildSHA(f[2]) {
		t.Fatalf("version printed an invalid build sha %q", f[2])
	}
	if len(f) > 3 {
		t.Fatalf("version output %q", out.String())
	}
}
