package agentexec

import (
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

// fakeKeepServer is an in-process HTTP-over-UDS keep-agent test double.
type fakeKeepServer struct {
	t      *testing.T
	sock   string
	dir    string
	server *http.Server

	mu            sync.Mutex
	statusState   string
	statusEpoch   uint64
	leaseStatus   int
	leaseErrMsg   string
	leaseHandler  func(req KeepLeaseRequest) (KeepLeaseResponse, KeepLeaseFile, string) // returns resp, lease.json, apiKey
	leaseReqs     []KeepLeaseRequest
	renewIDs      []string
	reports       []KeepReportRequest
	releasedIDs   []string
	activeLeases  map[string]string // lease_id -> dir
	releaseNotify chan string
}

func startFakeKeepServer(t *testing.T) *fakeKeepServer {
	t.Helper()
	// ADR-012: keep Unix socket path short so sun_path (<108 bytes) passes even
	// when TMPDIR is >=90 bytes long.
	sockDir, err := os.MkdirTemp("/tmp", "kp-")
	if err != nil {
		t.Fatalf("mkdtemp /tmp: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(sockDir) })
	sock := filepath.Join(sockDir, "ka.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatalf("listen unix %s: %v", sock, err)
	}
	f := &fakeKeepServer{
		t:             t,
		sock:          sock,
		dir:           t.TempDir(),
		statusState:   "connected",
		statusEpoch:   7,
		activeLeases:  map[string]string{},
		releaseNotify: make(chan string, 16),
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/lease", f.handleLease)
	mux.HandleFunc("/v1/renew", f.handleRenew)
	mux.HandleFunc("/v1/report", f.handleReport)
	mux.HandleFunc("/v1/release", f.handleRelease)
	mux.HandleFunc("/v1/state", f.handleState)
	f.server = &http.Server{Handler: mux}
	go func() { _ = f.server.Serve(ln) }()
	t.Cleanup(func() {
		_ = f.server.Close()
		_ = ln.Close()
	})
	return f
}

func decodeStrictJSON(r *http.Request, dst any) error {
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	return dec.Decode(dst)
}

func (f *fakeKeepServer) handleLease(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method", http.StatusMethodNotAllowed)
		return
	}
	var wireReq struct {
		Route      string `json:"route"`
		Pin        string `json:"pin"`
		Session    string `json:"session"`
		TTLSeconds int64  `json:"ttl_seconds"`
	}
	if err := decodeStrictJSON(r, &wireReq); err != nil {
		http.Error(w, "bad json: "+err.Error(), http.StatusBadRequest)
		return
	}
	req := KeepLeaseRequest{
		Route:      wireReq.Route,
		Pin:        wireReq.Pin,
		Session:    wireReq.Session,
		TTLSeconds: wireReq.TTLSeconds,
	}
	f.mu.Lock()
	f.leaseReqs = append(f.leaseReqs, req)
	errCode, errMsg := f.leaseStatus, f.leaseErrMsg
	handler := f.leaseHandler
	f.mu.Unlock()

	if errCode >= 400 {
		w.WriteHeader(errCode)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": errMsg})
		return
	}
	resp, lf, apiKey := handler(req)
	if resp.Dir == "" {
		resp.Dir = filepath.Join(f.dir, resp.Lease.LeaseID)
	}
	if err := os.MkdirAll(resp.Dir, 0o700); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	if apiKey != "" {
		keyPath := lf.APIKeyFile
		if keyPath == "" {
			keyPath = filepath.Join(resp.Dir, "api_key")
			lf.APIKeyFile = keyPath
		} else if !filepath.IsAbs(keyPath) {
			keyPath = filepath.Join(resp.Dir, keyPath)
		}
		if err := os.WriteFile(keyPath, []byte(apiKey+"\n"), 0o600); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
	}
	if lf.Home != "" {
		if err := os.MkdirAll(lf.Home, 0o700); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
	}
	if resp.LeaseFile == "" {
		resp.LeaseFile = filepath.Join(resp.Dir, "lease.json")
	}
	raw, err := json.Marshal(lf)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	if err := os.WriteFile(resp.LeaseFile, raw, 0o600); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	f.mu.Lock()
	f.activeLeases[resp.Lease.LeaseID] = resp.Dir
	f.mu.Unlock()

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(resp)
}

func (f *fakeKeepServer) handleRenew(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method", http.StatusMethodNotAllowed)
		return
	}
	var body struct {
		LeaseID    string `json:"lease_id"`
		TTLSeconds int64  `json:"ttl_seconds"`
	}
	if err := decodeStrictJSON(r, &body); err != nil {
		http.Error(w, "bad json: "+err.Error(), http.StatusBadRequest)
		return
	}
	if body.TTLSeconds <= 0 {
		http.Error(w, "ttl_seconds required", http.StatusBadRequest)
		return
	}
	f.mu.Lock()
	f.renewIDs = append(f.renewIDs, body.LeaseID)
	f.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write([]byte(`{"ok":true}`))
}

func (f *fakeKeepServer) handleReport(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method", http.StatusMethodNotAllowed)
		return
	}
	var body struct {
		LeaseID           string `json:"lease_id"`
		Outcome           string `json:"outcome"`
		RetryAfterSeconds int64  `json:"retry_after_seconds"`
	}
	if err := decodeStrictJSON(r, &body); err != nil {
		http.Error(w, "bad json: "+err.Error(), http.StatusBadRequest)
		return
	}
	switch body.Outcome {
	case KeepOutcomeOK, KeepOutcomeRateLimited, KeepOutcomeQuotaExhausted, KeepOutcomeAuthBroken, KeepOutcomeEndpoint5xx:
	default:
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusConflict)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": "invalid outcome " + body.Outcome})
		return
	}
	f.mu.Lock()
	f.reports = append(f.reports, KeepReportRequest{
		LeaseID:           body.LeaseID,
		Outcome:           body.Outcome,
		RetryAfterSeconds: body.RetryAfterSeconds,
	})
	f.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write([]byte(`{"ok":true}`))
}

func (f *fakeKeepServer) handleRelease(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method", http.StatusMethodNotAllowed)
		return
	}
	var body struct {
		LeaseID string `json:"lease_id"`
	}
	if err := decodeStrictJSON(r, &body); err != nil {
		http.Error(w, "bad json: "+err.Error(), http.StatusBadRequest)
		return
	}
	f.mu.Lock()
	f.releasedIDs = append(f.releasedIDs, body.LeaseID)
	dir := f.activeLeases[body.LeaseID]
	delete(f.activeLeases, body.LeaseID)
	f.mu.Unlock()
	if dir != "" {
		_ = os.RemoveAll(dir)
	}
	select {
	case f.releaseNotify <- body.LeaseID:
	default:
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write([]byte(`{"ok":true}`))
}

func (f *fakeKeepServer) handleState(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method", http.StatusMethodNotAllowed)
		return
	}
	f.mu.Lock()
	mode, epoch := f.statusState, f.statusEpoch
	held := make([]map[string]any, 0, len(f.activeLeases))
	for lid := range f.activeLeases {
		held = append(held, map[string]any{"lease_id": lid})
	}
	f.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"node":           "n252",
		"mode":           mode,
		"grace_until":    time.Now().Add(10 * time.Minute).UTC().Format(time.RFC3339),
		"last_contact":   time.Now().UTC().Format(time.RFC3339),
		"instance":       "inst-1",
		"epoch":          epoch,
		"held":           held,
		"cached_secrets": 3,
		"outbox":         0,
		"static_root":    "/run/keep-static",
	})
}

// scriptHerdr is a deterministic in-memory HerdrAPI that captures RunTerminalReq,
// optionally holds the pane open until released, emits screen text, and exits with a code.
type scriptHerdr struct {
	mu       sync.Mutex
	req      RunTerminalReq
	screen   string
	exitCode *int
	blockCh  chan struct{}
	killed   bool
}

func (s *scriptHerdr) ServerStatus(context.Context) (ServerStatus, error) { return ServerStatus{}, nil }
func (s *scriptHerdr) ListTerminals(context.Context) ([]string, error)    { return nil, nil }
func (s *scriptHerdr) SendText(context.Context, string, string) error     { return nil }
func (s *scriptHerdr) KillTerminal(context.Context, string) error {
	s.mu.Lock()
	s.killed = true
	ch := s.blockCh
	s.blockCh = nil
	s.mu.Unlock()
	if ch != nil {
		close(ch)
	}
	return nil
}
func (s *scriptHerdr) RunTerminal(_ context.Context, req RunTerminalReq) (string, error) {
	s.mu.Lock()
	s.req = req
	ec := s.exitCode
	s.mu.Unlock()
	// Simulate agent-wrap writing out/handoff.json when exiting normally.
	if ec != nil {
		var outDir, base string
		for i := 0; i+1 < len(req.Argv); i++ {
			switch req.Argv[i] {
			case "--out":
				outDir = req.Argv[i+1]
			case "--base":
				base = req.Argv[i+1]
			}
		}
		if outDir != "" {
			h := Handoff{Base: base, Head: base, BundleSHA256: proto.EmptySHA256Hex, EngineExit: ec}
			if b, err := json.Marshal(h); err == nil {
				_ = os.WriteFile(filepath.Join(outDir, HandoffFile), b, 0o600)
			}
		}
	}
	return "a-keep-term", nil
}
func (s *scriptHerdr) ReadTerminal(context.Context, string, int) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.screen, nil
}
func (s *scriptHerdr) GetTerminal(context.Context, string) (agentobs.HerdrTerminalInfo, error) {
	s.mu.Lock()
	ch := s.blockCh
	code := s.exitCode
	killed := s.killed
	s.mu.Unlock()
	if ch != nil {
		select {
		case <-ch:
		default:
			return agentobs.HerdrTerminalInfo{Address: "a-keep-term", Alive: true, PID: 424242}, nil
		}
	}
	if killed {
		return agentobs.HerdrTerminalInfo{Address: "a-keep-term", Alive: false, Reason: "killed"}, nil
	}
	return agentobs.HerdrTerminalInfo{Address: "a-keep-term", Alive: false, Exit: code}, nil
}

func newKeepTestGrant(jobID, engine string) *proto.Grant {
	in := proto.AgentGrantInputs{
		Engine:     engine,
		PromptMode: "interactive",
		Workspace:  &proto.AgentWorkspace{Repo: "spawn", Base: strings.Repeat("a", 40)},
	}
	raw, _ := json.Marshal(in)
	return &proto.Grant{
		V:          1,
		JobID:      jobID,
		LeaseEpoch: 1,
		Kind:       proto.JobKindAgent,
		Cost:       map[string]int64{"agent_" + engine: 1},
		Inputs:     raw,
	}
}

func TestKeepUDSClientRoundTripAndStatus(t *testing.T) {
	srv := startFakeKeepServer(t)
	srv.leaseHandler = func(req KeepLeaseRequest) (KeepLeaseResponse, KeepLeaseFile, string) {
		lid := "lease-roundtrip-1"
		return KeepLeaseResponse{
				Lease: KeepLeaseMeta{
					LeaseID: lid, EntryID: "e1", Kind: "claude_proxy",
					Generation: 3, Route: req.Route, Node: "n1",
				},
				Source: "local", Epoch: 7,
			}, KeepLeaseFile{
				LeaseID:     lid,
				EntryID:     "e1",
				Kind:        "claude_proxy",
				BaseURL:     "https://proxy.example.test",
				EgressProxy: "http://127.0.0.1:8888",
				ModelMap:    map[string]string{"default": "claude-sonnet-4", "opus": "claude-opus-4"},
			}, "sk-ant-synth-roundtrip-0001"
	}

	c := NewKeepClient(srv.sock)
	ctx := context.Background()

	st, err := c.Status(ctx)
	if err != nil || st.CanonicalState() != "connected" || st.Epoch != 7 {
		t.Fatalf("Status = %+v, err=%v", st, err)
	}
	srv.mu.Lock()
	srv.statusState = "blind"
	srv.mu.Unlock()
	if st, err := c.Status(ctx); err != nil || st.CanonicalState() != "blind" {
		t.Fatalf("blind Status = %+v, err=%v", st, err)
	}

	lease, err := c.Lease(ctx, KeepLeaseRequest{Route: "claude-main", Session: "sess-1", TTLSeconds: 300})
	if err != nil {
		t.Fatalf("Lease: %v", err)
	}
	if lease.LeaseID() != "lease-roundtrip-1" || lease.Data.BaseURL != "https://proxy.example.test" {
		t.Fatalf("unexpected lease: %+v", lease)
	}
	if err := c.Renew(ctx, lease.LeaseID(), 300); err != nil {
		t.Fatalf("Renew: %v", err)
	}
	if err := c.Report(ctx, KeepReportRequest{LeaseID: lease.LeaseID(), Outcome: KeepOutcomeOK}); err != nil {
		t.Fatalf("Report(ok): %v", err)
	}
	if err := c.Report(ctx, KeepReportRequest{LeaseID: lease.LeaseID(), Outcome: "429", RetryAfterSeconds: 30}); err != nil {
		t.Fatalf("Report(429->rate_limited): %v", err)
	}
	if err := c.Report(ctx, KeepReportRequest{LeaseID: lease.LeaseID(), Outcome: "bogus"}); err == nil {
		t.Fatalf("expected unsupported outcome to fail")
	}
	if err := c.Release(ctx, lease.LeaseID()); err != nil {
		t.Fatalf("Release: %v", err)
	}
	if _, err := os.Stat(lease.LeaseFile); !os.IsNotExist(err) {
		t.Fatalf("expected fake keep-agent to wipe lease dir on release, stat err=%v", err)
	}
	srv.mu.Lock()
	gotReports := slices.Clone(srv.reports)
	srv.mu.Unlock()
	if len(gotReports) != 2 || gotReports[1].Outcome != KeepOutcomeRateLimited || gotReports[1].RetryAfterSeconds != 30 {
		t.Fatalf("unexpected reports: %+v", gotReports)
	}
}

func TestKeepClaudeProxyLifecycleRenewReportReleaseAndZeroLeak(t *testing.T) {
	const synthSecret = "sk-ant-synth-keep-secret-9876543210abcdef"

	srv := startFakeKeepServer(t)
	srv.leaseHandler = func(req KeepLeaseRequest) (KeepLeaseResponse, KeepLeaseFile, string) {
		lid := "lease-claude-proxy-1"
		return KeepLeaseResponse{
				Lease: KeepLeaseMeta{
					LeaseID: lid, EntryID: "e-claude", Kind: "claude_proxy",
					Route: req.Route, Node: "n252",
				},
				Source: "local", Epoch: 9,
			}, KeepLeaseFile{
				LeaseID:     lid,
				Kind:        "claude_proxy",
				BaseURL:     "https://relay.internal.test/anthropic",
				EgressProxy: "http://127.0.0.1:9090",
				ModelMap: map[string]string{
					"default": "claude-sonnet-4-6",
					"opus":    "claude-opus-4-6",
					"sonnet":  "claude-sonnet-4-6",
					"haiku":   "claude-haiku-4-5",
				},
			}, synthSecret
	}

	// Host login home with .claude/.credentials.json MUST NOT be used for claude_proxy!
	hostHome := t.TempDir()
	if err := os.MkdirAll(filepath.Join(hostHome, ".claude"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(hostHome, ".claude", ".credentials.json"), []byte(`{"token":"host-oauth"}`), 0o600); err != nil {
		t.Fatal(err)
	}

	zero := 0
	herdr := &scriptHerdr{
		screen:   "agent finished cleanly\n",
		exitCode: &zero,
		blockCh:  make(chan struct{}),
	}
	var logMu sync.Mutex
	var execLogs []string
	workRoot := t.TempDir()
	resultDir := filepath.Join(t.TempDir(), "res")

	ex, err := New(Config{
		WorkRoot:        workRoot,
		Capacities:      map[string]int64{"agent_claude": 1},
		EngineHomes:     map[string]string{"claude": hostHome},
		Herdr:           herdr,
		Mirrors:         fixedMirror{dir: t.TempDir()},
		Self:            "/bin/true",
		PollInterval:    15 * time.Millisecond,
		KeepAgentSocket: srv.sock,
		KeepRoutes:      map[string]string{"claude": "claude-proxy-route"},
		KeepLeaseTTL:    120 * time.Millisecond, // renews every 60ms
		ProcessAlive:    func(int) bool { return false },
		ProcessStartID:  func(int) (string, bool) { return "sid-1", true },
		Logf: func(format string, a ...any) {
			logMu.Lock()
			execLogs = append(execLogs, fmt.Sprintf(format, a...))
			logMu.Unlock()
		},
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer ex.Close()

	job, err := ex.Start(newKeepTestGrant("job-keep-claude-1", "claude"), resultDir)
	if err != nil {
		t.Fatalf("Start: %v", err)
	}

	// Wait for at least one periodic renew before letting the pane exit.
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		srv.mu.Lock()
		nRenew := len(srv.renewIDs)
		srv.mu.Unlock()
		if nRenew > 0 {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	close(herdr.blockCh)

	select {
	case <-job.Done():
	case <-time.After(5 * time.Second):
		t.Fatal("job did not finish")
	}

	// Check injected env & isolated ephemeral home (NOT hostHome!).
	herdr.mu.Lock()
	env := herdr.req.Env
	herdr.mu.Unlock()
	if env["HOME"] == hostHome || env["HOME"] == "" {
		t.Fatalf("claude_proxy must use isolated ephemeral HOME, got %q (hostHome=%q)", env["HOME"], hostHome)
	}
	if _, err := os.Stat(filepath.Join(env["HOME"], ".claude", ".credentials.json")); err == nil {
		t.Fatalf("ephemeral home must not expose host .credentials.json")
	}
	wantEnv := map[string]string{
		"ANTHROPIC_BASE_URL":             "https://relay.internal.test/anthropic",
		"ANTHROPIC_AUTH_TOKEN":           synthSecret,
		"ANTHROPIC_MODEL":                "claude-sonnet-4-6",
		"ANTHROPIC_DEFAULT_OPUS_MODEL":   "claude-opus-4-6",
		"ANTHROPIC_DEFAULT_SONNET_MODEL": "claude-sonnet-4-6",
		"ANTHROPIC_DEFAULT_HAIKU_MODEL":  "claude-haiku-4-5",
		"HTTPS_PROXY":                    "http://127.0.0.1:9090",
		"HTTP_PROXY":                     "http://127.0.0.1:9090",
	}
	for k, want := range wantEnv {
		if env[k] != want {
			t.Errorf("env[%s] = %q, want %q", k, env[k], want)
		}
	}

	// Check renew, report("ok"), and release happened.
	srv.mu.Lock()
	leaseReqs := slices.Clone(srv.leaseReqs)
	renewIDs := slices.Clone(srv.renewIDs)
	reports := slices.Clone(srv.reports)
	releasedIDs := slices.Clone(srv.releasedIDs)
	srv.mu.Unlock()

	if len(leaseReqs) != 1 || leaseReqs[0].Route != "claude-proxy-route" || leaseReqs[0].Session != "job-keep-claude-1" {
		t.Fatalf("unexpected lease reqs: %+v", leaseReqs)
	}
	if len(renewIDs) == 0 {
		t.Fatalf("expected at least one /v1/renew while job was running")
	}
	if len(reports) != 1 || reports[0].Outcome != "ok" || reports[0].LeaseID != "lease-claude-proxy-1" {
		t.Fatalf("unexpected reports: %+v", reports)
	}
	if !slices.Equal(releasedIDs, []string{"lease-claude-proxy-1"}) {
		t.Fatalf("unexpected releasedIDs: %+v", releasedIDs)
	}

	// Zero secret leakage across job log, meta.json, and executor logs!
	for _, name := range []string{"log", "meta.json"} {
		b, _ := os.ReadFile(filepath.Join(resultDir, name))
		if strings.Contains(string(b), synthSecret) {
			t.Fatalf("SECRET LEAKED into %s", name)
		}
	}
	logMu.Lock()
	joinedLogs := strings.Join(execLogs, "\n")
	logMu.Unlock()
	if strings.Contains(joinedLogs, synthSecret) {
		t.Fatalf("SECRET LEAKED into executor logs")
	}
}

func TestKeepProxyKindsCodexAndHTTPProxyAndCLIKinds(t *testing.T) {
	cases := []struct {
		name       string
		engine     string
		kind       string
		protocol   string
		apiKey     string
		useCLIHome bool
		wantEnv    map[string]string
	}{
		{
			name:   "codex_proxy",
			engine: "codex",
			kind:   "codex_proxy",
			apiKey: "sk-openai-synth-codex-111",
			wantEnv: map[string]string{
				"OPENAI_BASE_URL": "https://relay.example.test/v1",
				"OPENAI_API_KEY":  "sk-openai-synth-codex-111",
			},
		},
		{
			name:     "http_proxy_anthropic",
			engine:   "claude",
			kind:     "http_proxy",
			protocol: "anthropic",
			apiKey:   "sk-ant-synth-http-222",
			wantEnv: map[string]string{
				"ANTHROPIC_BASE_URL":   "https://relay.example.test/v1",
				"ANTHROPIC_AUTH_TOKEN": "sk-ant-synth-http-222",
			},
		},
		{
			name:     "http_proxy_openai_default",
			engine:   "codex",
			kind:     "http_proxy",
			protocol: "openai",
			apiKey:   "sk-openai-synth-http-333",
			wantEnv: map[string]string{
				"OPENAI_BASE_URL": "https://relay.example.test/v1",
				"OPENAI_API_KEY":  "sk-openai-synth-http-333",
			},
		},
		{
			name:       "codex_cli_home",
			engine:     "codex",
			kind:       "codex_cli",
			useCLIHome: true,
		},
		{
			name:       "agy_cli_home",
			engine:     "agy",
			kind:       "agy_cli",
			useCLIHome: true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := startFakeKeepServer(t)
			cliHome := ""
			srv.leaseHandler = func(req KeepLeaseRequest) (KeepLeaseResponse, KeepLeaseFile, string) {
				lid := "lease-" + tc.name
				lf := KeepLeaseFile{
					LeaseID:  lid,
					Kind:     tc.kind,
					Protocol: tc.protocol,
				}
				if tc.useCLIHome {
					cliHome = filepath.Join(srv.dir, lid, "home")
					lf.Home = cliHome
				} else {
					lf.BaseURL = "https://relay.example.test/v1"
				}
				return KeepLeaseResponse{
					Lease: KeepLeaseMeta{LeaseID: lid, Kind: tc.kind, Route: req.Route},
				}, lf, tc.apiKey
			}

			zero := 0
			herdr := &scriptHerdr{exitCode: &zero}
			ex, err := New(Config{
				WorkRoot:        t.TempDir(),
				Capacities:      map[string]int64{"agent_" + tc.engine: 1},
				Herdr:           herdr,
				Mirrors:         fixedMirror{dir: t.TempDir()},
				Self:            "/bin/true",
				PollInterval:    10 * time.Millisecond,
				KeepAgentSocket: srv.sock,
				KeepRoutes:      map[string]string{tc.engine: "route-" + tc.engine},
				ProcessAlive:    func(int) bool { return false },
			})
			if err != nil {
				t.Fatalf("New: %v", err)
			}
			defer ex.Close()

			// Note: NO static EngineHomes configured at all!
			job, err := ex.Start(newKeepTestGrant("job-"+tc.name, tc.engine), filepath.Join(t.TempDir(), "res"))
			if err != nil {
				t.Fatalf("Start(%s): %v", tc.name, err)
			}
			<-job.Done()

			herdr.mu.Lock()
			env := herdr.req.Env
			herdr.mu.Unlock()
			if tc.useCLIHome {
				if env["HOME"] != cliHome {
					t.Fatalf("CLI HOME = %q, want %q", env["HOME"], cliHome)
				}
			} else {
				for k, want := range tc.wantEnv {
					if env[k] != want {
						t.Errorf("env[%s] = %q, want %q", k, env[k], want)
					}
				}
			}
			srv.mu.Lock()
			released := slices.Clone(srv.releasedIDs)
			srv.mu.Unlock()
			if len(released) != 1 {
				t.Fatalf("expected 1 release, got %v", released)
			}
		})
	}
}

func TestKeepOutcomeClassificationAndGuaranteedReleaseOnCancel(t *testing.T) {
	cases := []struct {
		name           string
		exitCode       int
		cancel         bool
		screen         string
		wantReported   bool
		wantOutcome    string
		wantRetryAfter int64
	}{
		{
			name:         "exit_0_reports_ok",
			exitCode:     0,
			screen:       "done",
			wantReported: true,
			wantOutcome:  KeepOutcomeOK,
		},
		{
			name:           "nonzero_http_429_reports_rate_limited",
			exitCode:       1,
			screen:         "API error: HTTP 429 Too Many Requests (retry-after: 45)\n",
			wantReported:   true,
			wantOutcome:    KeepOutcomeRateLimited,
			wantRetryAfter: 45,
		},
		{
			name:         "nonzero_http_401_reports_auth_broken",
			exitCode:     1,
			screen:       "Error: status code 401: invalid_api_key\n",
			wantReported: true,
			wantOutcome:  KeepOutcomeAuthBroken,
		},
		{
			name:         "nonzero_http_503_reports_endpoint_5xx",
			exitCode:     1,
			screen:       "API error: HTTP/2 503 Service Unavailable\n",
			wantReported: true,
			wantOutcome:  KeepOutcomeEndpoint5xx,
		},
		{
			name:         "ordinary_nonzero_skips_report",
			exitCode:     1,
			screen:       "FAIL: TestFoo (expected 4290, got 4010, port 5000)\n1 test failed\n",
			wantReported: false,
		},
		{
			name:         "cancelled_skips_report_but_releases",
			cancel:       true,
			screen:       "working...",
			wantReported: false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := startFakeKeepServer(t)
			srv.leaseHandler = func(req KeepLeaseRequest) (KeepLeaseResponse, KeepLeaseFile, string) {
				lid := "lease-" + tc.name
				return KeepLeaseResponse{
						Lease: KeepLeaseMeta{LeaseID: lid, Kind: "codex_proxy", Route: req.Route},
					}, KeepLeaseFile{
						LeaseID: lid, Kind: "codex_proxy", BaseURL: "https://relay.example.test",
					}, "sk-synth-outcome-key"
			}

			ec := tc.exitCode
			herdr := &scriptHerdr{screen: tc.screen, exitCode: &ec}
			if tc.cancel {
				herdr.blockCh = make(chan struct{})
			}
			ex, err := New(Config{
				WorkRoot:        t.TempDir(),
				Capacities:      map[string]int64{"agent_codex": 1},
				Herdr:           herdr,
				Mirrors:         fixedMirror{dir: t.TempDir()},
				Self:            "/bin/true",
				PollInterval:    10 * time.Millisecond,
				KeepAgentSocket: srv.sock,
				KeepRoutes:      map[string]string{"codex": "codex-main"},
				ProcessAlive:    func(int) bool { return false },
			})
			if err != nil {
				t.Fatalf("New: %v", err)
			}
			defer ex.Close()

			job, err := ex.Start(newKeepTestGrant("job-"+tc.name, "codex"), filepath.Join(t.TempDir(), "res"))
			if err != nil {
				t.Fatalf("Start: %v", err)
			}
			if tc.cancel {
				time.Sleep(40 * time.Millisecond)
				job.(*Job).Cancel("cancelled")
			}
			select {
			case <-job.Done():
			case <-time.After(5 * time.Second):
				t.Fatal("job did not finish")
			}

			srv.mu.Lock()
			reports := slices.Clone(srv.reports)
			released := slices.Clone(srv.releasedIDs)
			srv.mu.Unlock()

			if tc.wantReported {
				if len(reports) != 1 || reports[0].Outcome != tc.wantOutcome || reports[0].RetryAfterSeconds != tc.wantRetryAfter {
					t.Fatalf("reports = %+v, want outcome=%q retry_after_seconds=%d", reports, tc.wantOutcome, tc.wantRetryAfter)
				}
			} else if len(reports) != 0 {
				t.Fatalf("expected no /v1/report, got %+v", reports)
			}
			if len(released) != 1 || released[0] != "lease-"+tc.name {
				t.Fatalf("expected guaranteed /v1/release, got %+v", released)
			}
		})
	}
}

func TestKeepAdmissionDenialDoesNotFallbackToHostHome(t *testing.T) {
	srv := startFakeKeepServer(t)
	srv.mu.Lock()
	srv.leaseStatus = http.StatusServiceUnavailable
	srv.leaseErrMsg = "all credentials cooling down"
	srv.mu.Unlock()

	hostHome := t.TempDir()
	ex, err := New(Config{
		WorkRoot:        t.TempDir(),
		Capacities:      map[string]int64{"agent_claude": 1},
		EngineHomes:     map[string]string{"claude": hostHome},
		Herdr:           &scriptHerdr{},
		Mirrors:         fixedMirror{dir: t.TempDir()},
		KeepAgentSocket: srv.sock,
		KeepRoutes:      map[string]string{"claude": "claude-main"},
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer ex.Close()

	_, err = ex.Start(newKeepTestGrant("job-keep-denied", "claude"), filepath.Join(t.TempDir(), "res"))
	if err == nil || !errors.Is(err, heartbeat.ErrRefused) || !strings.Contains(err.Error(), "all credentials cooling down") {
		t.Fatalf("expected explicit refusal on keep-agent denial, got: %v", err)
	}
}

func TestKeepBackwardCompatibilityUnroutedEngineUsesStaticEngineHome(t *testing.T) {
	srv := startFakeKeepServer(t)
	srv.mu.Lock()
	srv.leaseStatus = http.StatusInternalServerError
	srv.leaseErrMsg = "must not be called"
	srv.mu.Unlock()

	staticHome := t.TempDir()
	zero := 0
	herdr := &scriptHerdr{exitCode: &zero}
	ex, err := New(Config{
		WorkRoot:        t.TempDir(),
		Capacities:      map[string]int64{"agent_codex": 1},
		EngineHomes:     map[string]string{"codex": staticHome},
		Herdr:           herdr,
		Mirrors:         fixedMirror{dir: t.TempDir()},
		Self:            "/bin/true",
		PollInterval:    10 * time.Millisecond,
		KeepAgentSocket: srv.sock,
		KeepRoutes:      map[string]string{"claude": "claude-only"}, // codex NOT in KeepRoutes
		ProcessAlive:    func(int) bool { return false },
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer ex.Close()

	job, err := ex.Start(newKeepTestGrant("job-unrouted-codex", "codex"), filepath.Join(t.TempDir(), "res"))
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	<-job.Done()

	herdr.mu.Lock()
	gotHome := herdr.req.Env["HOME"]
	herdr.mu.Unlock()
	if gotHome != staticHome {
		t.Fatalf("unrouted engine HOME = %q, want static %q", gotHome, staticHome)
	}
	srv.mu.Lock()
	nReqs := len(srv.leaseReqs)
	srv.mu.Unlock()
	if nReqs != 0 {
		t.Fatalf("keep-agent should not be called for unrouted engine, got %d reqs", nReqs)
	}
}

func TestKeepJailMasksHideHostKeepDirsWhileBindingLeaseHomeWritable(t *testing.T) {
	root := t.TempDir()
	keepSockDir := filepath.Join(root, "keep-agent-sock-dir")
	keepJobsDir := filepath.Join(root, "keep-jobs")
	leaseDir := filepath.Join(keepJobsDir, "lease-1")
	leaseHome := filepath.Join(leaseDir, "home")
	userHome := filepath.Join(root, "user-home")
	userKeep := filepath.Join(userHome, ".keep")
	emptyFile := filepath.Join(root, "empty")
	emptyDir := filepath.Join(root, "empty.d")
	jobDir := filepath.Join(root, "job")
	mirrorDir := filepath.Join(root, "mirror.git")

	for _, d := range []string{keepSockDir, leaseHome, userKeep, emptyDir, filepath.Join(jobDir, "l0"), filepath.Join(jobDir, "out"), mirrorDir} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(emptyFile, nil, 0o444); err != nil {
		t.Fatal(err)
	}

	sock := filepath.Join(keepSockDir, "keep-agent.sock")
	ms := MaskSet{
		Home:            userHome,
		KeepAgentSocket: sock,
		ForbidReadable:  []string{keepJobsDir},
	}
	masks := ms.Masks()
	uid := strconv.Itoa(os.Getuid())
	for _, want := range []string{
		keepSockDir,
		filepath.Join("/run/user", uid, "keep"),
		filepath.Join("/run/user", uid, "keep-agent"),
		"/run/keep",
		"/run/keep-jobs",
		userKeep,
	} {
		if !slices.Contains(masks, want) {
			t.Errorf("MaskSet.Masks() missing %q (got %v)", want, masks)
		}
	}

	j := Jail{
		Bwrap:    "/usr/bin/bwrap",
		Empty:    emptyFile,
		EmptyDir: emptyDir,
		Masks:    masks,
	}
	argv, err := j.Argv(Launch{
		Ask:    tiers.Ask{Tier: tiers.L0, MB: 16},
		Dir:    jobDir,
		Home:   leaseHome,
		Self:   "/bin/true",
		Mirror: mirrorDir,
		Base:   strings.Repeat("b", 40),
		Engine: []string{"codex"},
		Env:    map[string]string{"HOME": leaseHome},
	})
	if err != nil {
		t.Fatalf("Jail.Argv: %v", err)
	}

	// Verify host keepSockDir & userKeep are masked read-only with emptyDir,
	// keepJobsDir is masked with a read-only tmpfs shell, and leaseHome is
	// bound writable AFTER the masks (last-mount-wins).
	joined := strings.Join(argv, " ")
	for _, want := range []string{
		"--ro-bind " + emptyDir + " " + keepSockDir,
		"--ro-bind " + emptyDir + " " + userKeep,
		"--tmpfs " + keepJobsDir,
		"--dir " + leaseHome,
		"--remount-ro " + keepJobsDir,
		"--bind " + leaseHome + " " + leaseHome,
	} {
		if !strings.Contains(joined, want) {
			t.Errorf("bwrap argv missing %q\nargv: %s", want, joined)
		}
	}
	maskIdx := strings.Index(joined, "--remount-ro "+keepJobsDir)
	bindIdx := strings.Index(joined, "--bind "+leaseHome+" "+leaseHome)
	if maskIdx < 0 || bindIdx < 0 || bindIdx <= maskIdx {
		t.Fatalf("expected --bind %s after --remount-ro %s\nargv: %s", leaseHome, keepJobsDir, joined)
	}
}
