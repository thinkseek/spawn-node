package enroll_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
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

// enrolledFiles are the files a re-enrollment may replace only on success.
var enrolledFiles = []string{identity.KeyFile, identity.PrimaryPubFile, enroll.SpecFile}

func snapshotEnrolled(t *testing.T, dir string) map[string][]byte {
	t.Helper()
	out := map[string][]byte{}
	for _, f := range enrolledFiles {
		b, err := os.ReadFile(filepath.Join(dir, f))
		if err != nil {
			t.Fatal(err)
		}
		out[f] = b
	}
	return out
}

func assertEnrolledUntouched(t *testing.T, dir string, want map[string][]byte) {
	t.Helper()
	for _, f := range enrolledFiles {
		p := filepath.Join(dir, f)
		b, err := os.ReadFile(p)
		if err != nil {
			t.Fatalf("%s: %v", f, err)
		}
		if !bytes.Equal(b, want[f]) {
			t.Fatalf("%s changed by a failed re-enrollment", f)
		}
		if fi, _ := os.Stat(p); fi.Mode().Perm() != 0o600 {
			t.Fatalf("%s: mode %04o", f, fi.Mode().Perm())
		}
	}
	ents, _ := os.ReadDir(dir)
	for _, e := range ents {
		if strings.HasPrefix(e.Name(), ".") && strings.Contains(e.Name(), ".tmp") {
			t.Fatalf("temporary file left behind: %s", e.Name())
		}
	}
}

// enrolledEnv is a node enrolled once through the fixture token.
func enrolledEnv(t *testing.T) (*env, string, *enroll.Result) {
	t.Helper()
	e := setup(t)
	res, err := enroll.Enroll(context.Background(), e.cfg)
	if err != nil {
		t.Fatal(err)
	}
	_, token := fixturePrimary(t)
	return e, token, res
}

func TestEnrollReplaceDefaultStillRefuses(t *testing.T) {
	e, token, _ := enrolledEnv(t)
	e.gw.AddToken(token, "n252") // a valid token is not enough without Replace
	before := snapshotEnrolled(t, e.state.Dir)
	seen := len(e.gw.Seen())
	if _, err := enroll.Enroll(context.Background(), e.cfg); !errors.Is(err, enroll.ErrAlreadyEnrolled) {
		t.Fatalf("second enroll without Replace: %v", err)
	}
	if len(e.gw.Seen()) != seen {
		t.Fatal("a refused re-enrollment reached the gateway")
	}
	assertEnrolledUntouched(t, e.state.Dir, before)
}

func TestEnrollReplaceFailureLeavesStateUntouched(t *testing.T) {
	for name, arrange := range map[string]func(t *testing.T, e *env, token string) enroll.Config{
		"spent token": func(_ *testing.T, e *env, _ string) enroll.Config {
			return e.cfg // the fixture token was consumed by the first enrollment
		},
		"substituted primary": func(_ *testing.T, e *env, token string) enroll.Config {
			e.gw.AddToken(token, "n252")
			_, other, _ := ed25519.GenerateKey(nil)
			e.gw.Primary = other
			return e.cfg
		},
		"forged answer": func(_ *testing.T, e *env, token string) enroll.Config {
			e.gw.AddToken(token, "n252")
			e.gw.OnEnroll = func(r fakegw.Reply) fakegw.Reply {
				_, k, _ := ed25519.GenerateKey(nil)
				r.SignWith = k
				return r
			}
			return e.cfg
		},
		"unsigned answer": func(_ *testing.T, e *env, token string) enroll.Config {
			e.gw.AddToken(token, "n252")
			e.gw.OnEnroll = func(r fakegw.Reply) fakegw.Reply { r.Unsigned = true; return r }
			return e.cfg
		},
		"signed refusal": func(_ *testing.T, e *env, token string) enroll.Config {
			e.gw.AddToken(token, "n252")
			e.gw.OnEnroll = func(fakegw.Reply) fakegw.Reply { return e.gw.Refusal(409, "name_taken") }
			return e.cfg
		},
		"gateway offline": func(t *testing.T, e *env, _ string) enroll.Config {
			srv := httptest.NewServer(e.gw)
			url := srv.URL
			srv.Close()
			g, err := transport.ParseGateway(url, nil)
			if err != nil {
				t.Fatal(err)
			}
			c := e.cfg
			c.Gateway = g
			return c
		},
	} {
		t.Run(name, func(t *testing.T) {
			e, token, _ := enrolledEnv(t)
			before := snapshotEnrolled(t, e.state.Dir)
			c := arrange(t, e, token)
			c.Replace = true
			spec, err := enroll.DefaultSpec("n252", "c1")
			if err != nil {
				t.Fatal(err)
			}
			c.Spec = spec
			if res, err := enroll.Enroll(context.Background(), c); err == nil {
				t.Fatalf("re-enrollment accepted: %+v", res)
			}
			assertEnrolledUntouched(t, e.state.Dir, before)
		})
	}
}

func TestEnrollReplaceSuccessReplacesIdentity(t *testing.T) {
	e, token, first := enrolledEnv(t)
	oldKey, err := e.state.LoadKey()
	if err != nil {
		t.Fatal(err)
	}
	e.gw.AddToken(token, "n252")
	spec, err := enroll.DefaultSpec("n252", "c1")
	if err != nil {
		t.Fatal(err)
	}
	c := e.cfg
	c.Replace = true
	c.Spec = spec
	res, err := enroll.Enroll(context.Background(), c)
	if err != nil {
		t.Fatal(err)
	}
	newKey, err := e.state.LoadKey()
	if err != nil {
		t.Fatal(err)
	}
	if newKey.Equal(oldKey) {
		t.Fatal("node.key not replaced")
	}
	if res.NodeID == first.NodeID || res.NodeID != identity.NodeID(newKey) {
		t.Fatalf("node id %s (first %s, key %s)", res.NodeID, first.NodeID, identity.NodeID(newKey))
	}
	seen := e.gw.Seen()
	last := seen[len(seen)-1]
	if last.Env.Path != "/node/v1/enroll" || last.Env.NodeID != res.NodeID || last.Env.Seq != 0 {
		t.Fatalf("re-enrollment request %+v", last.Env)
	}
	if b, _ := os.ReadFile(filepath.Join(e.state.Dir, enroll.SpecFile)); !bytes.Equal(b, spec) {
		t.Fatalf("spec.json %s", b)
	}
	primary, _ := fixturePrimary(t)
	if got, err := e.state.PrimaryPub(); err != nil || !got.Equal(primary.Public()) {
		t.Fatalf("primary.pub: %v", err)
	}
	if res.PrimaryKeyID != first.PrimaryKeyID {
		t.Fatalf("primary key id %s", res.PrimaryKeyID)
	}
	for _, f := range enrolledFiles {
		if fi, err := os.Stat(filepath.Join(e.state.Dir, f)); err != nil || fi.Mode().Perm() != 0o600 {
			t.Fatalf("%s: %v %v", f, fi, err)
		}
	}
	if v := e.gw.Violations(); len(v) != 0 {
		t.Fatalf("violations: %v", v)
	}
}
