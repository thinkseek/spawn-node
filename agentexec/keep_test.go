package agentexec

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/thinkseek/spawn-node/agentobs"
	"github.com/thinkseek/spawn-node/heartbeat"
	"github.com/thinkseek/spawn-node/proto"
	"github.com/thinkseek/spawn-node/tiers"
)

type fakeKeepReport struct {
	LeaseID           string `json:"lease_id"`
	Outcome           string `json:"outcome"`
	RetryAfterSeconds int64  `json:"retry_after_seconds"`
}
type fakeKeepServer struct {
	sock, dir, mode, leaseErr, nextKey string
	leaseJSON, respDir                 string
	nextLease                          KeepLease
	// leases and leaseErrs answer the next lease requests in order.
	leases                             []KeepLease
	leaseErrs                          []string
	leaseRoutes, renewIDs, releasedIDs []string
	reports                            []fakeKeepReport
	active                             map[string]string
	renewed                            chan struct{}
	mu                                 sync.Mutex
}

func mustOK(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func startFakeKeepServer(t *testing.T) *fakeKeepServer {
	t.Helper()
	sockDir, err := os.MkdirTemp("/tmp", "kp-") // ADR-012: short sun_path
	mustOK(t, err)
	t.Cleanup(func() { _ = os.RemoveAll(sockDir) })
	ln, err := net.Listen("unix", filepath.Join(sockDir, "ka.sock"))
	mustOK(t, err)
	f := &fakeKeepServer{sock: ln.Addr().String(), dir: t.TempDir(), mode: "connected", active: map[string]string{}, renewed: make(chan struct{}, 1)}
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		strict := func(dst any) bool {
			d := json.NewDecoder(r.Body)
			d.DisallowUnknownFields()
			if err := d.Decode(dst); err != nil {
				http.Error(w, err.Error(), 400)
				return false
			}
			return true
		}
		switch r.URL.Path {
		case "/v1/state":
			held := []map[string]any{}
			for id := range f.active {
				held = append(held, map[string]any{"lease_id": id})
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"mode": f.mode, "epoch": 7, "held": held})
		case "/v1/lease":
			var req struct {
				Route, Pin, Session string
				TTLSeconds          int64 `json:"ttl_seconds"`
			}
			if !strict(&req) {
				return
			}
			lf, errMsg := f.nextLease, f.leaseErr
			if len(f.leases) > 0 {
				lf, f.leases = f.leases[0], f.leases[1:]
			}
			if len(f.leaseErrs) > 0 {
				errMsg, f.leaseErrs = f.leaseErrs[0], f.leaseErrs[1:]
			}
			f.leaseRoutes = append(f.leaseRoutes, req.Route)
			if errMsg != "" {
				w.WriteHeader(503)
				_ = json.NewEncoder(w).Encode(map[string]string{"error": errMsg})
				return
			}
			dir := filepath.Join(f.dir, lf.LeaseID)
			_ = os.MkdirAll(cmp.Or(lf.Home, dir), 0o700)
			if f.nextKey != "" {
				lf.APIKeyFile = cmp.Or(lf.APIKeyFile, filepath.Join(dir, "api_key"))
				kp := lf.APIKeyFile
				if !filepath.IsAbs(kp) {
					kp = filepath.Join(dir, kp)
				}
				_ = os.WriteFile(kp, []byte(f.nextKey+"\n"), 0o600)
			}
			raw, _ := json.Marshal(lf)
			if f.leaseJSON != "" {
				raw = []byte(f.leaseJSON)
			}
			leaseFile := filepath.Join(dir, "lease.json")
			_ = os.WriteFile(leaseFile, raw, 0o600)
			f.active[lf.LeaseID] = dir
			respDir := cmp.Or(f.respDir, dir)
			_ = json.NewEncoder(w).Encode(map[string]any{"lease": map[string]any{"lease_id": lf.LeaseID, "kind": lf.Kind, "expires_at": lf.ExpiresAt}, "dir": respDir, "lease_file": leaseFile})
		case "/v1/renew":
			var b struct {
				LeaseID    string `json:"lease_id"`
				TTLSeconds int64  `json:"ttl_seconds"`
			}
			if !strict(&b) || b.TTLSeconds <= 0 {
				http.Error(w, "bad renew", http.StatusBadRequest)
				return
			}
			f.renewIDs = append(f.renewIDs, b.LeaseID)
			if len(f.renewed) == 0 {
				f.renewed <- struct{}{}
			}
		case "/v1/report":
			var b fakeKeepReport
			if !strict(&b) {
				return
			}
			if !slices.Contains([]string{"ok", "rate_limited", "quota_exhausted", "auth_broken", "endpoint_5xx"}, b.Outcome) {
				w.WriteHeader(http.StatusConflict)
				return
			}
			f.reports = append(f.reports, b)
		case "/v1/release":
			var b struct {
				LeaseID string `json:"lease_id"`
			}
			if !strict(&b) {
				return
			}
			f.releasedIDs = append(f.releasedIDs, b.LeaseID)
			_ = os.RemoveAll(f.active[b.LeaseID])
			delete(f.active, b.LeaseID)
		}
	})}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close(); _ = ln.Close() })
	return f
}

type scriptHerdr struct {
	HerdrAPI
	mu       sync.Mutex
	req      RunTerminalReq
	runs     int // terminal.run calls
	screen   string
	exitCode *int
	exits    []int // one exit status per terminal.run, in order
	cur      *int  // the last run's exit status
	blockCh  chan struct{}
	killed   bool
}

func (s *scriptHerdr) ReadTerminal(context.Context, string, int) (string, error) {
	return s.screen, nil
}
func (s *scriptHerdr) KillTerminal(context.Context, string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.killed = true; s.blockCh != nil {
		close(s.blockCh)
		s.blockCh = nil
	}
	return nil
}
func (s *scriptHerdr) RunTerminal(_ context.Context, req RunTerminalReq) (string, error) {
	s.req, s.runs = req, s.runs+1
	exit := s.exitCode
	if len(s.exits) > 0 {
		v := s.exits[0]
		s.exits, exit = s.exits[1:], &v
	}
	s.cur = exit
	if oi := slices.Index(req.Argv, "--out"); exit != nil && oi >= 0 {
		base := req.Argv[slices.Index(req.Argv, "--base")+1]
		b, _ := json.Marshal(Handoff{Base: base, Head: base, BundleSHA256: proto.EmptySHA256Hex, EngineExit: exit})
		_ = os.WriteFile(filepath.Join(req.Argv[oi+1], HandoffFile), b, 0o600)
	}
	return "a-k", nil
}
func (s *scriptHerdr) GetTerminal(context.Context, string) (agentobs.HerdrTerminalInfo, error) {
	s.mu.Lock()
	ch, killed := s.blockCh, s.killed
	s.mu.Unlock()
	select {
	case <-ch:
	default:
		if ch != nil {
			return agentobs.HerdrTerminalInfo{Address: "a-k", Alive: true, PID: 424242}, nil
		}
	}
	if killed {
		return agentobs.HerdrTerminalInfo{Address: "a-k", Reason: "killed"}, nil
	}
	exit := s.exitCode
	if s.cur != nil {
		exit = s.cur
	}
	return agentobs.HerdrTerminalInfo{Address: "a-k", Exit: exit}, nil
}
func newKeepGrant(jobID, engine string) *proto.Grant {
	raw, _ := json.Marshal(proto.AgentGrantInputs{Engine: engine, PromptMode: "interactive", Workspace: &proto.AgentWorkspace{Repo: "spawn", Base: strings.Repeat("a", 40)}})
	return &proto.Grant{V: 1, JobID: jobID, LeaseEpoch: 1, Kind: proto.JobKindAgent, Cost: map[string]int64{"agent_" + engine: 1}, Inputs: raw}
}
func newKeepExec(t *testing.T, srv *fakeKeepServer, herdr *scriptHerdr, eng, route string, mutate func(*Config)) *Executor {
	t.Helper()
	cfg := Config{
		WorkRoot: t.TempDir(), Capacities: map[string]int64{"agent_" + eng: 1}, Herdr: herdr,
		Mirrors: fixedMirror{dir: t.TempDir()}, Self: "/bin/true", PollInterval: 10 * time.Millisecond,
		KeepAgentSocket: srv.sock, KeepRoutes: map[string]string{eng: route},
		ProcessAlive: func(int) bool { return false }, ProcessStartID: func(int) (string, bool) { return "sid-1", true },
	}
	if mutate != nil {
		mutate(&cfg)
	}
	ex, err := New(cfg)
	mustOK(t, err)
	t.Cleanup(func() { ex.Close() })
	return ex
}
func runKeepJob(t *testing.T, srv *fakeKeepServer, herdr *scriptHerdr, eng, route string, cancel bool) {
	t.Helper()
	job, err := newKeepExec(t, srv, herdr, eng, route, nil).Start(newKeepGrant("j-"+eng, eng), filepath.Join(t.TempDir(), "res"))
	mustOK(t, err)
	if cancel {
		time.Sleep(40 * time.Millisecond)
		job.(*Job).Cancel("cancelled")
	}
	<-job.Done()
}

func TestKeepUDSClientWireContract(t *testing.T) {
	srv := startFakeKeepServer(t)
	srv.nextLease, srv.nextKey = KeepLease{LeaseID: "lease-rt-1", Kind: "claude_proxy", ExpiresAt: time.Now().Add(time.Minute).UTC(), BaseURL: "https://p.test", APIKeyFile: "api_key"}, "sk-synth-1"
	c, ctx := NewKeepClient(srv.sock), context.Background()
	if st, err := c.Status(ctx); err != nil || st.CanonicalState() != "connected" || st.Epoch != 7 {
		t.Fatalf("Status = %+v, %v", st, err)
	}
	lease, err := c.Lease(ctx, "claude-main", "sess-1", 300)
	if mustOK(t, err); lease.LeaseID != "lease-rt-1" || !filepath.IsAbs(lease.APIKeyFile) {
		t.Fatalf("Lease = %+v", lease)
	}
	srv.mode = "blind"
	link := filepath.Join(t.TempDir(), "sym")
	_ = os.Symlink(lease.APIKeyFile, link)
	if st, err := c.Status(ctx); err != nil || st.CanonicalState() != "blind" || len(st.Held) != 1 {
		t.Fatalf("blind/held = %+v, %v", st, err)
	}
	if _, err := readRegularNoFollow(link, 4<<10); err == nil {
		t.Fatal("symlink accepted")
	}
	for _, err := range []error{c.Renew(ctx, lease.LeaseID, 300), c.Report(ctx, lease.LeaseID, "ok", 0), c.Report(ctx, lease.LeaseID, "429", 30)} {
		mustOK(t, err)
	}
	if resp, err := c.client.Post("http://keep/v1/report", "application/json", bytes.NewBufferString(`{"lease_id":"lease-rt-1","outcome":"bogus"}`)); c.Report(ctx, lease.LeaseID, "bogus", 0) == nil || err != nil || resp.StatusCode != 409 {
		t.Fatalf("bad outcome: resp=%v err=%v", resp, err)
	}
	mustOK(t, c.Release(ctx, lease.LeaseID))
	if _, err := os.Stat(lease.LeaseFile); !os.IsNotExist(err) || len(srv.reports) != 2 || srv.reports[1].Outcome != "rate_limited" || srv.reports[1].RetryAfterSeconds != 30 {
		t.Fatalf("stat=%v reports=%+v", err, srv.reports)
	}
}
func TestKeepClaudeProxyLifecycleAndZeroLeak(t *testing.T) {
	const secret = "sk-ant-synth-keep-secret-9876543210abcdef"
	srv, hostHome, resDir, zero := startFakeKeepServer(t), t.TempDir(), filepath.Join(t.TempDir(), "res"), 0
	srv.nextLease, srv.nextKey = KeepLease{
		LeaseID: "lease-claude-1", Kind: "claude_proxy", BaseURL: "https://relay.test/ant", EgressProxy: "http://127.0.0.1:9090",
		ModelMap: map[string]string{"default": "claude-sonnet-4-6", "opus": "claude-opus-4-6", "sonnet": "claude-sonnet-4-6", "haiku": "claude-haiku-4-5"},
	}, secret
	_ = os.MkdirAll(filepath.Join(hostHome, ".claude"), 0o700)
	_ = os.WriteFile(filepath.Join(hostHome, ".claude", ".credentials.json"), []byte(`{"token":"host"}`), 0o600)
	herdr := &scriptHerdr{screen: "ok\n", exitCode: &zero, blockCh: make(chan struct{})}
	var logBuf strings.Builder
	ex := newKeepExec(t, srv, herdr, "claude", "claude-proxy-route", func(c *Config) {
		c.EngineHomes, c.KeepLeaseTTL = map[string]string{"claude": hostHome}, 120*time.Millisecond
		c.Logf = func(f string, a ...any) { srv.mu.Lock(); fmt.Fprintf(&logBuf, f+"\n", a...); srv.mu.Unlock() }
	})
	job, err := ex.Start(newKeepGrant("job-claude-1", "claude"), resDir)
	mustOK(t, err)
	<-srv.renewed
	close(herdr.blockCh)
	<-job.Done()
	env := herdr.req.Env
	if _, credErr := os.Stat(filepath.Join(env["HOME"], ".claude", ".credentials.json")); env["HOME"] == hostHome || env["HOME"] == "" || credErr == nil {
		t.Fatalf("claude_proxy HOME not isolated: %q", env["HOME"])
	}
	for k, want := range map[string]string{
		"ANTHROPIC_BASE_URL": "https://relay.test/ant", "ANTHROPIC_AUTH_TOKEN": secret, "ANTHROPIC_MODEL": "claude-sonnet-4-6",
		"ANTHROPIC_DEFAULT_OPUS_MODEL": "claude-opus-4-6", "ANTHROPIC_DEFAULT_SONNET_MODEL": "claude-sonnet-4-6",
		"ANTHROPIC_DEFAULT_HAIKU_MODEL": "claude-haiku-4-5", "HTTPS_PROXY": "http://127.0.0.1:9090", "HTTP_PROXY": "http://127.0.0.1:9090",
	} {
		if env[k] != want {
			t.Errorf("env[%s] = %q, want %q", k, env[k], want)
		}
	}
	logRaw, _ := os.ReadFile(filepath.Join(resDir, "log"))
	metaRaw, _ := os.ReadFile(filepath.Join(resDir, "meta.json"))
	if len(srv.renewIDs) == 0 || len(srv.reports) != 1 || srv.reports[0].Outcome != "ok" || !slices.Equal(srv.releasedIDs, []string{"lease-claude-1"}) || strings.Contains(string(logRaw)+string(metaRaw)+logBuf.String(), secret) {
		t.Fatalf("renew=%d reports=%+v released=%v", len(srv.renewIDs), srv.reports, srv.releasedIDs)
	}
}
func TestKeepKindsOutcomesAdmissionAndJail(t *testing.T) {
	for _, tc := range []struct{ name, eng, kind, proto, key, uEnv, kEnv string }{
		{"codex_proxy", "codex", "codex_proxy", "", "sk-oai-1", "OPENAI_BASE_URL", "OPENAI_API_KEY"},
		{"http_ant", "claude", "http_proxy", "anthropic", "sk-ant-2", "ANTHROPIC_BASE_URL", "ANTHROPIC_AUTH_TOKEN"},
		{"http_oai", "codex", "http_proxy", "openai", "sk-oai-3", "OPENAI_BASE_URL", "OPENAI_API_KEY"},
		{"codex_cli", "codex", "codex_cli", "", "", "", ""}, {"agy_cli", "agy", "agy_cli", "", "", "", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv, zero := startFakeKeepServer(t), 0
			srv.nextLease, srv.nextKey = KeepLease{LeaseID: "l-" + tc.name, Kind: tc.kind, Protocol: tc.proto, BaseURL: "https://r.test/v1"}, tc.key
			if tc.key == "" {
				srv.nextLease.Home, srv.nextLease.BaseURL = filepath.Join(srv.dir, srv.nextLease.LeaseID, "home"), ""
			}
			herdr := &scriptHerdr{exitCode: &zero}
			runKeepJob(t, srv, herdr, tc.eng, "r-"+tc.eng, false)
			if (tc.key == "" && herdr.req.Env["HOME"] != srv.nextLease.Home) || (tc.key != "" && (herdr.req.Env[tc.uEnv] != "https://r.test/v1" || herdr.req.Env[tc.kEnv] != tc.key)) || len(srv.releasedIDs) != 1 {
				t.Fatalf("env=%v released=%v", herdr.req.Env, srv.releasedIDs)
			}
		})
	}
	for _, tc := range []struct {
		name, screen, want string
		ec                 int
		retry              int64
	}{
		{"ok", "done", "ok", 0, 0}, {"429", "HTTP 429 Too Many Requests (retry-after: 45)\n", "rate_limited", 1, 45},
		{"401", "Error: status code 401: invalid_api_key\n", "auth_broken", 1, 0}, {"503", "API error: HTTP/2 503 Service Unavailable\n", "endpoint_5xx", 1, 0},
		{"nonzero", "FAIL: expected 4290, got 4010, port 5000\n", "", 1, 0}, {"cancel", "working...", "", -1, 0},
	} {
		t.Run("out_"+tc.name, func(t *testing.T) {
			srv, ec := startFakeKeepServer(t), max(tc.ec, 0)
			srv.nextLease, srv.nextKey = KeepLease{LeaseID: "l-" + tc.name, Kind: "codex_proxy", BaseURL: "https://r.test"}, "sk-s"
			herdr := &scriptHerdr{screen: tc.screen, exitCode: &ec}
			if tc.ec < 0 {
				herdr.blockCh = make(chan struct{})
			}
			runKeepJob(t, srv, herdr, "codex", "codex-main", tc.ec < 0)
			if (tc.want != "" && (len(srv.reports) != 1 || srv.reports[0].Outcome != tc.want || srv.reports[0].RetryAfterSeconds != tc.retry)) || (tc.want == "" && len(srv.reports) != 0) || !slices.Equal(srv.releasedIDs, []string{"l-" + tc.name}) {
				t.Fatalf("reports=%+v released=%v", srv.reports, srv.releasedIDs)
			}
		})
	}
	srv, staticHome, zero := startFakeKeepServer(t), t.TempDir(), 0
	srv.leaseErr = "all credentials cooling down"
	herdr := &scriptHerdr{exitCode: &zero}
	ex := newKeepExec(t, srv, herdr, "claude", "claude-main", func(c *Config) {
		c.Capacities["agent_codex"], c.EngineHomes = 1, map[string]string{"claude": staticHome, "codex": staticHome}
	})
	if _, err := ex.Start(newKeepGrant("j-denied", "claude"), filepath.Join(t.TempDir(), "r1")); !errors.Is(err, heartbeat.ErrRefused) || !strings.Contains(err.Error(), srv.leaseErr) {
		t.Fatalf("expected refusal, got: %v", err)
	}
	job, err := ex.Start(newKeepGrant("j-unrouted", "codex"), filepath.Join(t.TempDir(), "r2"))
	mustOK(t, err)
	<-job.Done()
	if herdr.req.Env["HOME"] != staticHome || len(srv.leaseRoutes) != 1 {
		t.Fatalf("unrouted HOME=%q routes=%v", herdr.req.Env["HOME"], srv.leaseRoutes)
	}
	root, uid := t.TempDir(), strconv.Itoa(os.Getuid())
	p := func(s string) string { return filepath.Join(root, s) }
	for _, d := range []string{"ks", "kj/l1/home", "uh/.keep", "ed", "job/l0", "job/out", "m.git"} {
		_ = os.MkdirAll(p(d), 0o700)
	}
	_ = os.WriteFile(p("e"), nil, 0o444)
	masks := MaskSet{Home: p("uh"), KeepAgentSocket: p("ks/ka.sock"), ForbidReadable: []string{p("kj")}}.Masks()
	argv, err := (Jail{Bwrap: "/usr/bin/bwrap", Empty: p("e"), EmptyDir: p("ed"), Masks: masks}).Argv(Launch{
		Ask: tiers.Ask{Tier: tiers.L0, MB: 16}, Dir: p("job"), Home: p("kj/l1/home"), Self: "/bin/true",
		Mirror: p("m.git"), Base: strings.Repeat("b", 40), Engine: []string{"codex"}, Env: map[string]string{"HOME": p("kj/l1/home")},
	})
	mustOK(t, err)
	joined := strings.Join(argv, " ")
	for _, w := range []string{p("ks"), filepath.Join("/run/user", uid, "keep"), filepath.Join("/run/user", uid, "keep-agent"), "/run/keep", "/run/keep-jobs", p("uh/.keep")} {
		if !slices.Contains(masks, w) {
			t.Errorf("Masks() missing %q", w)
		}
	}
	for _, w := range []string{"--ro-bind " + p("ed") + " " + p("ks"), "--ro-bind " + p("ed") + " " + p("uh/.keep"), "--tmpfs " + p("kj"), "--remount-ro " + p("kj"), "--bind " + p("kj/l1/home") + " " + p("kj/l1/home")} {
		if !strings.Contains(joined, w) {
			t.Errorf("argv missing %q", w)
		}
	}
	if strings.Index(joined, "--bind "+p("kj/l1/home")+" "+p("kj/l1/home")) <= strings.Index(joined, "--remount-ro "+p("kj")) {
		t.Fatalf("leaseHome bind not after --remount-ro")
	}
}
