package daemon

import (
	"bufio"
	"context"
	"crypto/ed25519"
	"crypto/sha1"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/thinkseek/spawn-node/cas"
	"github.com/thinkseek/spawn-node/enroll"
	"github.com/thinkseek/spawn-node/identity"
	"github.com/thinkseek/spawn-node/internal/fakegw"
	"github.com/thinkseek/spawn-node/internal/fakehost"
	"github.com/thinkseek/spawn-node/internal/hostmem"
	"github.com/thinkseek/spawn-node/internal/testrepo"
	"github.com/thinkseek/spawn-node/internal/transport"
	"github.com/thinkseek/spawn-node/proto"
)

const token = "sne1.QEFCQ0RFRkdISUpLTE1OT1BRUlNUVVZXWFlaW1xdXl8.JPbtasv-EAnAMNfKVnwzyg"

type node struct {
	t       *testing.T
	gw      *fakegw.Gateway
	g       *transport.Gateway
	root    string
	nodeID  string
	cfg     *Config
	host    *fakehost.Host // the daemon's disks and memory (roomy unless a test fills them)
	mu      sync.Mutex
	specs   [][]byte
	beats   []proto.Heartbeat
	missing []string // what the gate executor lacks
	ready   chan *Node
	logs    strings.Builder
	logsMu  sync.Mutex
	running context.CancelFunc
	done    chan error
}

// roomyHost is one roomy "/" and 64 GiB of RAM, most of it available.
func roomyHost() *fakehost.Host {
	return fakehost.New("1 0 8:2 / / rw - ext4 /dev/sda2 rw").
		Size("/", 1<<40, 900<<30, 900<<30).
		SetMemory(hostmem.Sample{TotalBytes: 64 << 30, AvailBytes: 48 << 30}, nil)
}

// hermetic points the daemon's storage and gate probes at n's scripted
// host and program list, never at the machine running the tests.
func (n *node) hermetic(o *Options) {
	o.Disks, o.Memory = n.host, n.host.Memory
	o.ProbeGate = func() []string {
		n.mu.Lock()
		defer n.mu.Unlock()
		return n.missing
	}
}

func newNode(t *testing.T) *node {
	t.Helper()
	seed, _ := hex.DecodeString("202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f")
	gw := fakegw.New(ed25519.NewKeyFromSeed(seed))
	gw.AddToken(token, "n252")
	srv := httptest.NewServer(gw)
	t.Cleanup(srv.Close)
	g, err := transport.ParseGateway(srv.URL, srv.Client())
	if err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	t.Cleanup(func() { cas.RemoveTree(root) })
	st, err := identity.Open(filepath.Join(root, "state"))
	if err != nil {
		t.Fatal(err)
	}
	tok, _ := enroll.ParseToken(token)
	spec := []byte(`{"v":1,"name":"n252","cell_id":"c0","labels":["linux","tier:tmpfs-bwrap"],"resources_total":{"cores":8,"mem_mb":16000,"disk_mb":100000},"capacities_total":{"gate_sandbox":2},"tmpfs_budget_mb":65536,"holds":{"pg":"16"}}`)
	res, err := enroll.Enroll(context.Background(), enroll.Config{Gateway: g, Token: tok, State: st, Spec: spec})
	if err != nil {
		t.Fatal(err)
	}
	st.Close()
	n := &node{t: t, gw: gw, g: g, root: root, nodeID: res.NodeID, host: roomyHost(),
		cfg: &Config{Sandbox: "direct-unsafe", Holds: map[string]string{"pg": "16"}}}
	gw.OnSpec = func(env proto.Envelope, body []byte) fakegw.Reply {
		n.mu.Lock()
		n.specs = append(n.specs, append([]byte(nil), body...))
		n.mu.Unlock()
		return gw.Ack(proto.Ack{})
	}
	t.Cleanup(func() {
		n.stop()
		if v := gw.Violations(); len(v) != 0 {
			t.Errorf("the node sent requests the gateway refuses: %v", v)
		}
		if t.Failed() {
			n.logsMu.Lock()
			t.Logf("daemon log:\n%s", n.logs.String())
			n.logsMu.Unlock()
		}
	})
	return n
}

func (n *node) start() *Node {
	n.t.Helper()
	return n.startWith(nil)
}

// startWith starts the daemon with its options adjusted by customize.
func (n *node) startWith(customize func(*Options)) *Node {
	n.t.Helper()
	st, err := identity.Open(filepath.Join(n.root, "state"))
	if err != nil {
		n.t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	n.running, n.done, n.ready = cancel, make(chan error, 1), make(chan *Node, 1)
	o := Options{Gateway: n.g, Root: n.root, State: st, Config: n.cfg,
		MinNextBeat: 20 * time.Millisecond, EdgeSpacing: 20 * time.Millisecond,
		FetchSleep: func(ctx context.Context, _ time.Duration) bool { return ctx.Err() == nil },
		Logf: func(f string, a ...any) {
			n.logsMu.Lock()
			fmt.Fprintf(&n.logs, f+"\n", a...)
			n.logsMu.Unlock()
		},
		Ready: func(d *Node) { n.ready <- d },
	}
	n.hermetic(&o)
	if customize != nil {
		customize(&o)
	}
	go func() {
		defer st.Close()
		n.done <- Run(ctx, o)
	}()
	select {
	case d := <-n.ready:
		return d
	case err := <-n.done:
		n.t.Fatalf("daemon exited: %v", err)
	case <-time.After(10 * time.Second):
		n.t.Fatal("daemon not ready")
	}
	return nil
}

func (n *node) stop() {
	if n.running != nil {
		n.running()
		<-n.done
		n.running = nil
	}
}

func (n *node) lastSpecHolds() map[string]string {
	n.mu.Lock()
	defer n.mu.Unlock()
	if len(n.specs) == 0 {
		return nil
	}
	var s struct {
		Holds map[string]string `json:"holds"`
	}
	json.Unmarshal(n.specs[len(n.specs)-1], &s)
	return s.Holds
}

func eventually(t *testing.T, d time.Duration, what string, f func() bool) {
	t.Helper()
	deadline := time.Now().Add(d)
	for !f() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for: %s", what)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func (n *node) publish(b []byte) string {
	d := cas.SHA256Of(b).String()
	n.gw.PutArtifact(d, b)
	return d
}

func missing(requires, holds map[string]string) map[string]string {
	out := map[string]string{}
	for k, v := range requires {
		if holds[k] != v {
			out[k] = v
		}
	}
	return out
}

// A node with an empty disk reaches holds = requires from need_sync alone:
// the registry pack is fetched, unpacked into cargo-homes/<R>, verified by
// tree_sha256_v1 and made current; the lockfile (content-addressed by W)
// is fetched and installed into web-deps/<W>; the spec is re-registered
// and a `sync` beat follows.
func TestEmptyDiskReachesRequiresFromNeedSync(t *testing.T) {
	n := newNode(t)
	// The primary's cargo home: registry/ and git/, with a .package-cache
	// that tree_sha256_v1 skips for `registry`.
	src := t.TempDir()
	files := map[string]testrepo.File{
		"registry/index/github.com-1ecc6299db9ec823/.cache/se/rd/serde": {Body: "index"},
		"registry/cache/github.com-1ecc6299db9ec823/serde-1.0.0.crate":  {Body: strings.Repeat("crate", 1000)},
		"registry/src/github.com-1ecc6299db9ec823/serde-1.0.0/lib.rs":   {Body: "pub fn x() {}\n"},
		"git/db/foo-abc/HEAD": {Body: "ref: refs/heads/main\n"},
	}
	for p, f := range files {
		os.MkdirAll(filepath.Join(src, filepath.Dir(p)), 0o755)
		os.WriteFile(filepath.Join(src, p), []byte(f.Body), 0o644)
	}
	r, err := proto.TreeSHA256V1(src, true)
	if err != nil {
		t.Fatal(err)
	}
	files[".package-cache"] = testrepo.File{Body: "lock"}
	pack := testrepo.Pack(files)
	packDigest := n.publish(pack)
	n.gw.Manifest = map[string]any{"registry": r, "pack": map[string]any{"digest": packDigest, "size": len(pack)}}
	lock := []byte(`{"name":"spawn-web","lockfileVersion":3,"requires":true,"packages":{"":{"name":"spawn-web","version":"0.1.0","dependencies":{"left-pad":"1.3.0"}},"node_modules/left-pad":{"version":"1.3.0"}}}`)
	w := strings.TrimPrefix(n.publish(lock), "sha256:")
	n.cfg.WebInstall = []string{"sh", "-c", `grep -q left-pad package.json && mkdir -p node_modules/left-pad && echo ok > node_modules/left-pad/index.js`}
	requires := map[string]string{"registry": r, "web_lock": w, "pg": "16"}

	n.gw.OnBeat = func(env proto.Envelope, hb proto.Heartbeat, raw []byte) fakegw.Reply {
		n.mu.Lock()
		n.beats = append(n.beats, hb)
		n.mu.Unlock()
		return n.gw.Ack(proto.Ack{NextBeatMs: 50, LeaseTTLS: 90, NeedSync: missing(requires, n.lastSpecHolds())})
	}
	n.start()
	eventually(t, 20*time.Second, "spec holds = requires", func() bool {
		return len(missing(requires, n.lastSpecHolds())) == 0
	})
	eventually(t, 5*time.Second, "a sync beat naming the new spec", func() bool {
		n.mu.Lock()
		defer n.mu.Unlock()
		last := proto.SHA256Hex(n.specs[len(n.specs)-1])
		for _, b := range n.beats {
			if b.Edge == proto.EdgeSync && b.SpecSHA256 == last {
				return true
			}
		}
		return false
	})
	got, err := proto.TreeSHA256V1(filepath.Join(n.root, "cargo-homes", r), true)
	if err != nil || got != r {
		t.Fatalf("cargo-homes/<R> hashes to %s (%v)", got, err)
	}
	if fi, err := os.Stat(filepath.Join(n.root, "cargo-homes", r, "registry")); err != nil || fi.Mode().Perm()&0o222 != 0 {
		t.Fatalf("cargo-homes/<R> is not read-only: %v %v", fi, err)
	}
	if _, err := os.Stat(filepath.Join(n.root, "web-deps", w, "node_modules", "left-pad", "index.js")); err != nil {
		t.Fatal(err)
	}
}

// grantFor builds a signed gate grant whose inputs the fake gateway serves.
func (n *node) grantFor(job string, epoch uint64, gateSh string) proto.SignedGrant {
	n.t.Helper()
	r, err := testrepo.Make(n.t.TempDir())
	if err != nil {
		n.t.Fatal(err)
	}
	tmp := n.t.TempDir()
	bb, _ := r.Baseline(filepath.Join(tmp, "b"))
	db, _ := r.Delta(filepath.Join(tmp, "d"))
	tree, err := testrepo.FixtureTree("../../testdata/node-protocol-v1", "rsi/scenarios")
	if err != nil {
		n.t.Fatal(err)
	}
	tree["scripts/rsi/gate.sh"] = testrepo.File{Body: gateSh, Exec: true}
	ctl := testrepo.Pack(tree)
	art := func(role string, b []byte) proto.ArtifactURL {
		d := n.publish(b)
		return proto.ArtifactURL{Role: role, Digest: d, Size: int64(len(b)), URL: "/node/v1/artifacts/" + d}
	}
	g := map[string]any{
		"v": 1, "job_id": job, "lease_epoch": epoch, "node_id": n.nodeID, "kind": "gate",
		"expires_ms": n.gw.Now() + 60_000, "attempt": 1,
		"cost":      map[string]int64{"gate_sandbox": 1, "tmpfs_mb": 20480},
		"timeout_s": 60,
		"inputs": map[string]any{"repo": "spawn", "base": r.Base, "candidate": r.Candidate, "controller": strings.Repeat("c", 40),
			"scenarios_sha256": "191e8f57890fd35474a61e33b8876130b98c63388e00d05e7b4a36f4eb4e4707", "scenario": nil},
		"env":           map[string]string{"SPAWN_GATE_JOBS": "8"},
		"requires":      map[string]string{"pg": "16"},
		"artifact_urls": []proto.ArtifactURL{art("delta_bundle", db), art("baseline_bundle", bb), art("controller_pack", ctl)},
	}
	b, _ := json.Marshal(g)
	return n.gw.SignGrant(b)
}

const okGate = "#!/bin/sh\necho '| gate ok'\necho '! warn' >&2\nprintf '{\"v\":1,\"verdict\":\"accepted\"}\\n' > \"$SPAWN_GATE_VERDICT\"\nexit 0\n"

// beatScript drives a fake ledger for one job: grant it once, renew it
// while it is listed, acknowledge its result once one was accepted.
func (n *node) ledger(job string, sg proto.SignedGrant, accepted func() bool) {
	granted := false
	n.gw.OnBeat = func(env proto.Envelope, hb proto.Heartbeat, raw []byte) fakegw.Reply {
		n.mu.Lock()
		n.beats = append(n.beats, hb)
		n.mu.Unlock()
		a := proto.Ack{NextBeatMs: 50, LeaseTTLS: 90}
		if !granted {
			granted = true
			a.Grants = []proto.SignedGrant{sg}
		}
		for _, l := range hb.Leases {
			a.Renewed = append(a.Renewed, proto.JobEpoch{JobID: l.JobID, LeaseEpoch: l.LeaseEpoch})
		}
		for _, p := range hb.LeaseResultsPending {
			if accepted() {
				a.AckedResults = append(a.AckedResults, p)
			}
		}
		return n.gw.Ack(a)
	}
}

func (n *node) pendingInLastBeat() []proto.JobEpoch {
	n.mu.Lock()
	defer n.mu.Unlock()
	if len(n.beats) == 0 {
		return nil
	}
	return n.beats[len(n.beats)-1].LeaseResultsPending
}

// A grant travels the whole way: fetched, unbundled, run (fake gate.sh),
// its result built, signed over the metadata line only, streamed, verified
// by the gateway, and acknowledged; then nothing is pending.
func TestGateGrantEndToEnd(t *testing.T) {
	n := newNode(t)
	job := "gate-0123456789ab-k3x9q2ma"
	sg := n.grantFor(job, 1, okGate)
	n.ledger(job, sg, func() bool { return len(n.gw.Results()) > 0 })
	n.start()
	eventually(t, 30*time.Second, "result uploaded", func() bool { return len(n.gw.Results()) == 1 })
	res := n.gw.Results()[0]
	var m struct {
		JobID      string  `json:"job_id"`
		ExitCode   *int    `json:"exit_code"`
		VerdictRaw *string `json:"verdict_raw"`
		Inputs     struct {
			ScenariosSHA256 string `json:"scenarios_sha256"`
		} `json:"inputs"`
	}
	json.Unmarshal(res.Meta, &m)
	if m.JobID != job || m.ExitCode == nil || *m.ExitCode != 0 || m.VerdictRaw == nil || !strings.Contains(*m.VerdictRaw, "accepted") ||
		string(res.Log) != "| gate ok\n! warn\n" || m.Inputs.ScenariosSHA256 != "191e8f57890fd35474a61e33b8876130b98c63388e00d05e7b4a36f4eb4e4707" {
		t.Fatalf("meta %s log %q", res.Meta, res.Log)
	}
	if res.Env.BodySHA256Hex != proto.SHA256Hex(res.Meta) {
		t.Fatal("the signature does not cover exactly the metadata line")
	}
	eventually(t, 10*time.Second, "nothing pending after the ack", func() bool {
		n.mu.Lock()
		defer n.mu.Unlock()
		if len(n.beats) < 3 {
			return false
		}
		last := n.beats[len(n.beats)-1]
		return len(last.LeaseResultsPending) == 0 && len(last.Leases) == 0
	})
	n.mu.Lock()
	sawWarm := false
	for _, b := range n.beats {
		sawWarm = sawWarm || len(b.WarmBases) == 1
	}
	n.mu.Unlock()
	if !sawWarm {
		t.Fatal("warm_bases never named the base")
	}
	if len(n.gw.Results()) != 1 {
		t.Fatalf("result sent %d times", len(n.gw.Results()))
	}
}

// A result the gateway did not take (busy) is kept; after a restart the
// new boot advertises it in lease_results_pending and uploads it again.
func TestResultRetriedAfterRestart(t *testing.T) {
	n := newNode(t)
	job := "gate-0123456789ab-restart1"
	sg := n.grantFor(job, 1, okGate)
	var mu sync.Mutex
	busy := true
	n.gw.OnResult = func(proto.Envelope, []byte, []byte) fakegw.Reply {
		mu.Lock()
		defer mu.Unlock()
		if busy {
			return n.gw.Refusal(503, "busy")
		}
		return n.gw.Ack(proto.Ack{})
	}
	accepted := func() bool {
		mu.Lock()
		defer mu.Unlock()
		return !busy && len(n.gw.Results()) > 0
	}
	n.ledger(job, sg, accepted)
	n.start()
	eventually(t, 30*time.Second, "a refused upload", func() bool { return len(n.gw.Results()) >= 1 })
	eventually(t, 5*time.Second, "the result advertised as pending", func() bool {
		p := n.pendingInLastBeat()
		return len(p) == 1 && p[0].JobID == job
	})
	n.stop()
	mu.Lock()
	busy = false
	mu.Unlock()
	before := len(n.gw.Results())
	n.mu.Lock()
	n.beats = nil
	n.mu.Unlock()
	n.ledger(job, proto.SignedGrant{}, accepted)
	n.start()
	eventually(t, 10*time.Second, "uploaded by the new boot", func() bool { return len(n.gw.Results()) > before && accepted() })
	first, last := n.gw.Results()[0], n.gw.Results()[len(n.gw.Results())-1]
	if string(first.Meta) != string(last.Meta) || first.Env.BootID == last.Env.BootID {
		t.Fatal("the retry is not the same result from a new boot")
	}
	eventually(t, 5*time.Second, "the new boot's first beat", func() bool {
		n.mu.Lock()
		defer n.mu.Unlock()
		return len(n.beats) > 0
	})
	n.mu.Lock()
	boot := n.beats[0]
	n.mu.Unlock()
	if boot.Edge != proto.EdgeBoot || len(boot.LeaseResultsPending) != 1 {
		t.Fatalf("boot beat %+v", boot)
	}
}

// 409 lease_fenced for a result: the node stops advertising it.
func TestResultLeaseFenced(t *testing.T) {
	n := newNode(t)
	job := "gate-0123456789ab-fenced01"
	sg := n.grantFor(job, 1, okGate)
	n.gw.OnResult = func(proto.Envelope, []byte, []byte) fakegw.Reply { return n.gw.Refusal(409, "lease_fenced") }
	n.ledger(job, sg, func() bool { return false })
	d := n.start()
	eventually(t, 30*time.Second, "result refused", func() bool { return len(n.gw.Results()) == 1 })
	eventually(t, 5*time.Second, "no longer pending", func() bool {
		_, p := d.Leases.Snapshot()
		return len(p) == 0
	})
	time.Sleep(300 * time.Millisecond)
	if len(n.gw.Results()) != 1 {
		t.Fatal("a fenced result was sent again")
	}
}

func TestWorkerZeroDatabaseBoundary(t *testing.T) {
	if err := CheckZeroDatabaseEnv([]string{
		"PATH=/usr/bin:/bin",
		"HOME=/tmp",
		"SPAWN_GATE_PG_BIN=/data00/spawn-toolchain/bin-m2-pg",
		"SPAWN_GATE_PG_IMAGE=postgres:16-alpine",
		"RUSTUP_HOME=/data00/spawn-toolchain/rustup",
	}); err != nil {
		t.Fatalf("clean worker env rejected: %v", err)
	}

	const canary = "postgres://user:SUPER_SECRET_DB_CANARY_999@127.0.0.1/spawn"
	for _, key := range []string{"SPAWN_DATABASE_URL", "DATABASE_URL", "PGPASSWORD", "PGPASSFILE"} {
		t.Run(key, func(t *testing.T) {
			t.Setenv(key, canary)
			err := CheckZeroDatabaseEnv(os.Environ())
			if err == nil || !strings.Contains(err.Error(), key) {
				t.Fatalf("expected error naming %s, got %v", key, err)
			}
			if strings.Contains(err.Error(), canary) {
				t.Fatalf("CheckZeroDatabaseEnv leaked secret value: %v", err)
			}

			n := newNode(t)
			st, oerr := identity.Open(filepath.Join(n.root, "state"))
			if oerr != nil {
				t.Fatal(oerr)
			}
			defer st.Close()
			runErr := Run(context.Background(), Options{Gateway: n.g, Root: n.root, State: st, Config: n.cfg})
			code, ok := ExitCode(runErr)
			if !ok || code != 78 {
				t.Fatalf("daemon.Run with %s returned (%d, %v, %v), want exit 78", key, code, ok, runErr)
			}
			if strings.Contains(runErr.Error(), canary) {
				t.Fatalf("daemon.Run leaked secret value: %v", runErr)
			}
		})
	}
}

func TestResolveRustupHome(t *testing.T) {
	const home = "/home/node"
	cases := []struct {
		name       string
		configured string
		envRustup  string
		homeDir    string
		want       string
	}{
		{
			name:       "configured wins over env and home",
			configured: "/data00/spawn-toolchain/rustup/",
			envRustup:  "/env/rustup",
			homeDir:    home,
			want:       "/data00/spawn-toolchain/rustup",
		},
		{
			name:      "env RUSTUP_HOME wins over home fallback",
			envRustup: "/opt/rustup//",
			homeDir:   home,
			want:      "/opt/rustup",
		},
		{
			name:    "home dot rustup fallback cleans trailing slash",
			homeDir: home + "/",
			want:    filepath.Join(home, ".rustup"),
		},
		{
			name:       "configured dotdot is cleaned",
			configured: "/data00/toolchain/rustup/../rustup",
			homeDir:    home,
			want:       "/data00/toolchain/rustup",
		},
		{
			name:       "all sources empty",
			configured: "",
			envRustup:  "",
			homeDir:    "",
			want:       "",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := resolveRustupHome(tc.configured, tc.envRustup, tc.homeDir)
			if got != tc.want {
				t.Fatalf("resolveRustupHome(%q, %q, %q) = %q, want %q",
					tc.configured, tc.envRustup, tc.homeDir, got, tc.want)
			}
		})
	}
}

func TestObserveOnlyDaemonRunsTerminalBridge(t *testing.T) {
	seed, _ := hex.DecodeString("202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f")
	primaryPriv := ed25519.NewKeyFromSeed(seed)
	gw := fakegw.New(primaryPriv)
	gw.AddToken(token, "orb")

	// Start fake herdr-core UDS with one spawn_managed terminal t1.
	sockDir, err := os.MkdirTemp("/tmp", "hd-obs-*")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(sockDir)
	_ = os.Chmod(sockDir, 0o700)
	sockPath := filepath.Join(sockDir, "default.sock")
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				line, err := bufio.NewReader(conn).ReadBytes('\n')
				if err != nil {
					return
				}
				var req struct {
					ID     any    `json:"id"`
					Method string `json:"method"`
				}
				_ = json.Unmarshal(line, &req)
				if req.Method == "terminal.list" {
					resp, _ := json.Marshal(map[string]any{
						"jsonrpc": "2.0",
						"id":      req.ID,
						"result": map[string]any{
							"terminals": []map[string]any{{
								"address": "t1",
								"labels":  map[string]string{"spawn_owner": "sup", "spawn_terminal": "t1"},
								"state":   "running",
								"pid":     os.Getpid(),
								"cols":    80,
								"rows":    24,
							}},
						},
					})
					_, _ = conn.Write(append(resp, '\n'))
				}
			}(c)
		}
	}()
	t.Setenv("HC_SOCKET", sockPath)

	invReceived := make(chan string, 1)
	var nodePubOnce sync.Mutex
	var enrolledPub ed25519.PublicKey
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != proto.TerminalBridgePath {
			if r.URL.Path == "/node/v1/enroll" {
				raw, _ := io.ReadAll(r.Body)
				r.Body = io.NopCloser(strings.NewReader(string(raw)))
				var body struct {
					PubKey string `json:"pubkey"`
				}
				_ = json.Unmarshal(raw, &body)
				if pk, err := base64.RawURLEncoding.DecodeString(body.PubKey); err == nil {
					nodePubOnce.Lock()
					enrolledPub = ed25519.PublicKey(pk)
					nodePubOnce.Unlock()
				}
			}
			gw.ServeHTTP(w, r)
			return
		}
		nodePubOnce.Lock()
		pub := enrolledPub
		nodePubOnce.Unlock()
		env, err := proto.CheckRequest(&proto.RawRequest{Method: r.Method, Target: r.URL.RequestURI(), Header: r.Header}, pub)
		if err != nil {
			http.Error(w, err.Error(), http.StatusUnauthorized)
			return
		}
		hj := w.(http.Hijacker)
		conn, brw, err := hj.Hijack()
		if err != nil {
			return
		}
		defer conn.Close()
		sum := sha1.Sum([]byte(r.Header.Get("Sec-WebSocket-Key") + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"))
		accept := base64.StdEncoding.EncodeToString(sum[:])
		stMs := uint64(time.Now().UnixMilli())
		sigH, _ := proto.SignResponse(primaryPriv, env, 101, stMs, nil)
		fmt.Fprintf(brw, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: %s\r\nSec-WebSocket-Protocol: %s\r\nSpawn-Primary-Key: %s\r\nSpawn-Primary-Sig: %s\r\nSpawn-Server-Time-Ms: %d\r\n\r\n",
			accept, proto.BridgeWSSubprotocol, sigH.Get(proto.HeaderPrimaryKey), sigH.Get(proto.HeaderPrimarySig), stMs)
		_ = brw.Flush()

		var hdr [2]byte
		if _, err := io.ReadFull(brw.Reader, hdr[:]); err == nil {
			n := int(hdr[1] & 0x7F)
			if n == 126 {
				var ext [2]byte
				_, _ = io.ReadFull(brw.Reader, ext[:])
				n = int(binary.BigEndian.Uint16(ext[:]))
			}
			var mask [4]byte
			_, _ = io.ReadFull(brw.Reader, mask[:])
			pl := make([]byte, n)
			_, _ = io.ReadFull(brw.Reader, pl)
			for i := range pl {
				pl[i] ^= mask[i%4]
			}
			select {
			case invReceived <- string(pl):
			default:
			}
		}
	}))
	defer srv.Close()

	g, err := transport.ParseGateway(srv.URL, srv.Client())
	if err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	defer cas.RemoveTree(root)
	st, err := identity.Open(filepath.Join(root, "state"))
	if err != nil {
		t.Fatal(err)
	}
	tok, _ := enroll.ParseToken(token)
	obsSpec := []byte(`{"v":1,"name":"orb","cell_id":"c0","labels":["darwin","observe-only"],"resources_total":{"cores":8,"mem_mb":16000,"disk_mb":100000},"capacities_total":{},"tmpfs_budget_mb":0,"holds":{}}`)
	if _, err := enroll.Enroll(context.Background(), enroll.Config{Gateway: g, Token: tok, State: st, Spec: obsSpec}); err != nil {
		t.Fatal(err)
	}
	st.Close()

	nn := &node{t: t, gw: gw, g: g, root: root, host: roomyHost(), cfg: &Config{Sandbox: "direct-unsafe", HerdrSocket: sockPath}}
	d := nn.start()
	defer nn.stop()
	if d.TerminalBridge == nil {
		t.Fatal("observe-only node did not instantiate TerminalBridge")
	}
	select {
	case rawInv := <-invReceived:
		if !strings.Contains(rawInv, "--t1\"") || !strings.Contains(rawInv, "\"name\":\"t1\"") {
			t.Fatalf("unexpected inventory pushed from observe-only node: %s", rawInv)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for observe-only node to push terminal inventory")
	}
}
