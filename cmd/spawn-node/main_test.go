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

	"github.com/thinkseek/spawn-node/internal/fakegw"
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
