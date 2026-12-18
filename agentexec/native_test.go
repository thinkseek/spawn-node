package agentexec

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/thinkseek/spawn-node/agentobs"
	"github.com/thinkseek/spawn-node/heartbeat"
	"github.com/thinkseek/spawn-node/internal/hostdisk"
	"github.com/thinkseek/spawn-node/internal/transport"
	"github.com/thinkseek/spawn-node/proto"
	"github.com/thinkseek/spawn-node/result"
	"github.com/thinkseek/spawn-node/tiers"
	"github.com/thinkseek/spawn-node/watchdog"
)

func TestNativeResumeContracts(t *testing.T) {
	ws := &proto.AgentWorkspace{Repo: "spawn", Base: strings.Repeat("a", 40)}
	dig := "sha256:" + strings.Repeat("b", 64)
	marshalIn := func(in proto.AgentGrantInputs) json.RawMessage {
		b, err := json.Marshal(in)
		mustOK(t, err)
		return b
	}
	// Legacy grant without native_resume stays accepted.
	if in, err := proto.ParseAgentGrantInputs(marshalIn(proto.AgentGrantInputs{
		Engine: "claude", PromptMode: "oneshot", Workspace: ws, InitialPrompt: "hi",
	})); err != nil || in.NativeResume != nil {
		t.Fatalf("legacy oneshot: in=%+v err=%v", in, err)
	}
	// Seed mode (scope only) and restore mode (scope + session_id + content_sha256 + source binding).
	for _, nr := range []*proto.NativeResumeSpec{
		{Scope: "mission:m1/res:r1"},
		{Scope: "sha256:" + strings.Repeat("1", 64), SessionID: "sess-1", ContentSHA256: dig, SourceJobID: "job-1", SourceLeaseEpoch: 2},
	} {
		if _, err := proto.ParseAgentGrantInputs(marshalIn(proto.AgentGrantInputs{
			Engine: "claude", PromptMode: "oneshot", Workspace: ws, NativeResume: nr,
		})); err != nil {
			t.Fatalf("valid native_resume %+v rejected: %v", nr, err)
		}
	}
	// Invalid combinations rejected.
	for name, in := range map[string]proto.AgentGrantInputs{
		"non-oneshot":         {Engine: "claude", PromptMode: "resume", Workspace: ws, NativeResume: &proto.NativeResumeSpec{Scope: "s"}},
		"legacy resume clash": {Engine: "claude", PromptMode: "oneshot", Workspace: ws, ResumeNativeSessionID: "old", NativeResume: &proto.NativeResumeSpec{Scope: "s"}},
		"missing workspace":   {Engine: "claude", PromptMode: "oneshot", NativeResume: &proto.NativeResumeSpec{Scope: "s"}},
		"bad scope":           {Engine: "claude", PromptMode: "oneshot", Workspace: ws, NativeResume: &proto.NativeResumeSpec{Scope: "bad scope"}},
		"unpaired session":    {Engine: "claude", PromptMode: "oneshot", Workspace: ws, NativeResume: &proto.NativeResumeSpec{Scope: "s", SessionID: "sid-1"}},
		"unpaired digest":     {Engine: "claude", PromptMode: "oneshot", Workspace: ws, NativeResume: &proto.NativeResumeSpec{Scope: "s", ContentSHA256: dig}},
		"bad digest":          {Engine: "claude", PromptMode: "oneshot", Workspace: ws, NativeResume: &proto.NativeResumeSpec{Scope: "s", SessionID: "sid-1", ContentSHA256: "md5:123"}},
		"traversal session":   {Engine: "claude", PromptMode: "oneshot", Workspace: ws, NativeResume: &proto.NativeResumeSpec{Scope: "s", SessionID: "a..b", ContentSHA256: dig}},
		"source without sid":  {Engine: "claude", PromptMode: "oneshot", Workspace: ws, NativeResume: &proto.NativeResumeSpec{Scope: "s", SourceJobID: "job-1"}},
	} {
		if _, err := proto.ParseAgentGrantInputs(marshalIn(in)); err == nil {
			t.Errorf("%s: unexpectedly accepted", name)
		}
	}
	// ResultMeta validation for NativeSessionCandidate.
	zero := 0
	okMeta := result.Meta{
		V: 1, JobID: "job-1", LeaseEpoch: 3, ExitCode: &zero, LogSHA256: proto.EmptySHA256Hex,
		NativeSession: &result.NativeSessionCandidate{
			SessionID: "sid-1", ContentSHA256: dig, Bytes: 42, Engine: "claude", Model: "m1", Scope: "s1", JobID: "job-1", LeaseEpoch: 3,
		},
	}
	if err := okMeta.Validate(); err != nil {
		t.Fatalf("valid Meta: %v", err)
	}
	if _, err := okMeta.Marshal(); err != nil {
		t.Fatalf("marshal valid Meta: %v", err)
	}
	badMeta := okMeta
	badMeta.NativeSession = &result.NativeSessionCandidate{
		SessionID: "sid-1", ContentSHA256: dig, Bytes: 42, Engine: "claude", Scope: "s1", JobID: "other-job", LeaseEpoch: 3,
	}
	if err := badMeta.Validate(); err == nil {
		t.Fatal("mismatched job_id candidate accepted")
	}
}

type nativeHerdr struct {
	scriptHerdr
	onRun func(req RunTerminalReq)
}

func (h *nativeHerdr) RunTerminal(ctx context.Context, req RunTerminalReq) (string, error) {
	if h.onRun != nil {
		h.onRun(req)
	}
	return h.scriptHerdr.RunTerminal(ctx, req)
}

func nativeJSONLTurn(sid, model, msgID, userText string, inTok, outTok int) []byte {
	u := fmt.Sprintf(`{"type":"user","sessionId":%q,"uuid":"u-%s","timestamp":"2026-12-13T04:00:00Z","message":{"role":"user","content":%q}}`+"\n", sid, msgID, userText)
	a := fmt.Sprintf(`{"type":"assistant","sessionId":%q,"uuid":"a-%s","timestamp":"2026-12-13T04:00:01Z","message":{"id":%q,"role":"assistant","model":%q,"usage":{"input_tokens":%d,"output_tokens":%d}}}`, sid, msgID, msgID, model, inTok, outTok) + "\n"
	return []byte(u + a)
}

func newUsageCapturePusher(t *testing.T, root string) (*agentobs.Pusher, *[]proto.AgentEventEntry, *sync.Mutex) {
	t.Helper()
	_, primPriv, err := ed25519.GenerateKey(rand.Reader)
	mustOK(t, err)
	_, nodePriv, err := ed25519.GenerateKey(rand.Reader)
	mustOK(t, err)
	signer := &r2Signer{priv: nodePriv, nodeID: proto.KeyID(nodePriv.Public().(ed25519.PublicKey)), bootID: strings.Repeat("a", 32)}
	var mu sync.Mutex
	var got []proto.AgentEventEntry
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		var push proto.AgentEventsPush
		_ = json.Unmarshal(b, &push)
		mu.Lock()
		for _, ev := range push.Events {
			if ev.Kind.Detail.EventKind == "model_usage" {
				got = append(got, ev)
			}
		}
		mu.Unlock()
		now := uint64(time.Now().UnixMilli())
		seq, _ := proto.ParseDecimal(r.Header.Get(proto.HeaderNodeSeq))
		env := proto.Envelope{NodeID: signer.nodeID, BootID: signer.bootID, Seq: seq}
		ans, _ := json.Marshal(proto.AgentEventsAnswer{
			V: 1, ServerTimeMs: now, TerminalAddress: push.Terminal,
			Received: uint64(len(push.Events)), Inserted: uint64(len(push.Events)),
		})
		hdr, _ := proto.SignResponse(primPriv, env, 200, now, ans)
		for k, v := range hdr {
			w.Header()[k] = v
		}
		w.WriteHeader(200)
		_, _ = w.Write(ans)
	}))
	t.Cleanup(srv.Close)
	tgw, err := transport.ParseGateway(srv.URL, srv.Client())
	mustOK(t, err)
	cs, err := agentobs.OpenCursorStore(filepath.Join(root, agentobs.CursorsFile))
	mustOK(t, err)
	pusher, err := agentobs.NewPusher(agentobs.PusherConfig{
		Gateway: tgw, Signer: signer, Primary: primPriv.Public().(ed25519.PublicKey),
		Cursors: cs, FlushInterval: time.Hour,
	})
	mustOK(t, err)
	return pusher, &got, &mu
}

func newNativeTestExec(t *testing.T, srv *fakeKeepServer, herdr HerdrAPI, eng, route, nativeDir string, pusher *agentobs.Pusher, mutate func(*Config)) *Executor {
	t.Helper()
	l1Raw, err := os.MkdirTemp("/tmp", "nr-")
	mustOK(t, err)
	t.Cleanup(func() { _ = os.RemoveAll(l1Raw) })
	l1, err := filepath.EvalSymlinks(l1Raw)
	mustOK(t, err)
	emptyDir, empty := filepath.Join(t.TempDir(), "empty"), filepath.Join(t.TempDir(), "empty-file")
	mustOK(t, os.MkdirAll(emptyDir, 0o700))
	mustOK(t, os.WriteFile(empty, nil, 0o444))
	cfg := Config{
		WorkRoot: t.TempDir(), Node: "n-nat", BootID: "boot-nat",
		Capacities: map[string]int64{"agent_" + eng: 1}, Herdr: herdr,
		Mirrors: fixedMirror{dir: t.TempDir()}, Self: "/bin/true", PollInterval: 10 * time.Millisecond,
		Pusher: pusher, NativeSessionDir: nativeDir,
		ProcessAlive: func(int) bool { return false }, ProcessStartID: func(int) (string, bool) { return "sid-1", true },
		Tiers: tiers.New(tiers.Config{
			L0: watchdog.NewBudget(4096), NoRAMBound: true, L1CapMB: 1 << 20, L1Roots: []string{l1}, FloorL1: func() uint64 { return 0 },
			Statfs: func(string) (hostdisk.Usage, error) {
				return hostdisk.Usage{TotalBytes: 1 << 40, AvailBytes: 1 << 39}, nil
			},
		}),
		Jail: &Jail{Bwrap: "/usr/bin/bwrap", Empty: empty, EmptyDir: emptyDir},
	}
	if srv != nil && route != "" {
		cfg.KeepAgentSocket = srv.sock
		cfg.KeepRoutes = map[string]string{eng: route}
	}
	if mutate != nil {
		mutate(&cfg)
	}
	ex, err := New(cfg)
	mustOK(t, err)
	t.Cleanup(func() { ex.Close() })
	return ex
}

func makeNativeGrant(jobID string, epoch uint64, engine, model, repo string, nr *proto.NativeResumeSpec) *proto.Grant {
	raw, _ := json.Marshal(proto.AgentGrantInputs{
		Engine: engine, Model: model, PromptMode: "oneshot", InitialPrompt: "do work",
		Workspace: &proto.AgentWorkspace{Repo: repo, Base: strings.Repeat("a", 40)}, NativeResume: nr,
	})
	return &proto.Grant{
		V: 1, JobID: jobID, LeaseEpoch: epoch, NodeID: "node-1", Kind: proto.JobKindAgent,
		Cost: map[string]int64{"agent_" + engine: 1, tiers.KeyL0: 128}, Inputs: raw,
	}
}

func TestNativeResumeTwoTurn(t *testing.T) {
	srv := startFakeKeepServer(t)
	srv.nextKey = "sk-test-nat"
	srv.nextLease = KeepLease{LeaseID: "l-1", EntryID: "e-1", Kind: "claude_proxy", BaseURL: "https://relay.test", APIKeyFile: "api_key"}
	nativeDir := filepath.Join(t.TempDir(), "native-sessions")
	pusher, events, evMu := newUsageCapturePusher(t, t.TempDir())

	zero := 0
	var (
		capturedArgv [][]string
		capturedDirs []string
		turn         int
		turn1Raw     []byte
		symlinkMode  bool
	)
	herdr := &nativeHerdr{scriptHerdr: scriptHerdr{exitCode: &zero}}
	herdr.onRun = func(req RunTerminalReq) {
		turn++
		capturedArgv = append(capturedArgv, slices.Clone(req.Argv))
		di := slices.Index(req.Argv, "--dir")
		ws := filepath.Join(req.Argv[di+1], "ws")
		capturedDirs = append(capturedDirs, ws)
		proj := nonAlphaNum.ReplaceAllString(ws, "-")
		home := req.Env["HOME"]
		var sid string
		for i, a := range req.Argv {
			if (a == "--session-id" || a == "--resume") && i+1 < len(req.Argv) {
				sid = req.Argv[i+1]
			}
		}
		jdir := filepath.Join(home, ".claude", "projects", proj)
		mustOK(t, os.MkdirAll(jdir, 0o700))
		jp := filepath.Join(jdir, sid+".jsonl")
		if symlinkMode {
			target := filepath.Join(home, "outside.jsonl")
			mustOK(t, os.WriteFile(target, nativeJSONLTurn(sid, "model-a", "msg_sym", "hi", 10, 5), 0o600))
			_ = os.Remove(jp)
			mustOK(t, os.Symlink(target, jp))
			return
		}
		switch turn {
		case 1:
			turn1Raw = nativeJSONLTurn(sid, "model-a", "msg_t1", "remember TOKEN-99", 100, 20)
			mustOK(t, os.WriteFile(jp, turn1Raw, 0o600))
		case 2:
			got, err := os.ReadFile(jp)
			mustOK(t, err)
			if !bytes.Equal(got, turn1Raw) {
				t.Errorf("turn 2 restored bytes mismatch: got %d want %d", len(got), len(turn1Raw))
			}
			f, err := os.OpenFile(jp, os.O_APPEND|os.O_WRONLY, 0o600)
			mustOK(t, err)
			_, err = f.Write(nativeJSONLTurn(sid, "model-a", "msg_t2", "recall token", 50, 10))
			mustOK(t, err)
			mustOK(t, f.Close())
		}
	}
	ex := newNativeTestExec(t, srv, herdr, "claude", "claude-main", nativeDir, pusher, nil)

	// Turn 1: seed fresh native session in job-nat-1's isolated HOME.
	res1 := filepath.Join(t.TempDir(), "res1")
	g1 := makeNativeGrant("job-nat-1", 1, "claude", "model-a", "spawn", &proto.NativeResumeSpec{Scope: "mission:m1/res:r1"})
	j1, err := ex.Start(g1, res1)
	mustOK(t, err)
	<-j1.Done()
	m1, err := result.ReadMeta(res1)
	mustOK(t, err)
	if m1.NativeSession == nil {
		t.Fatalf("turn 1 missing NativeSession: %+v", m1)
	}
	cand1 := m1.NativeSession
	if cand1.Engine != "claude" || cand1.Model != "model-a" || cand1.Scope != "mission:m1/res:r1" ||
		cand1.JobID != "job-nat-1" || cand1.LeaseEpoch != 1 || cand1.Bytes != int64(len(turn1Raw)) ||
		cand1.ContentSHA256 != "sha256:"+proto.SHA256Hex(turn1Raw) {
		t.Fatalf("turn 1 candidate unexpected: %+v", cand1)
	}
	if !slices.Contains(capturedArgv[0], "--session-id") || slices.Contains(capturedArgv[0], "--resume") {
		t.Fatalf("turn 1 argv should use --session-id: %v", capturedArgv[0])
	}
	evMu.Lock()
	t1Count := len(*events)
	evMu.Unlock()
	if t1Count != 1 {
		t.Fatalf("turn 1 pushed %d usage events, want 1", t1Count)
	}

	// Turn 2: DIFFERENT job_id & working directory path, resuming confirmed candidate.
	srv.nextLease.LeaseID = "l-2"
	res2 := filepath.Join(t.TempDir(), "res2")
	g2 := makeNativeGrant("job-nat-2", 2, "claude", "model-a", "spawn", &proto.NativeResumeSpec{
		Scope:            "mission:m1/res:r1",
		SessionID:        cand1.SessionID,
		ContentSHA256:    cand1.ContentSHA256,
		SourceJobID:      cand1.JobID,
		SourceLeaseEpoch: cand1.LeaseEpoch,
	})
	j2, err := ex.Start(g2, res2)
	mustOK(t, err)
	<-j2.Done()
	m2, err := result.ReadMeta(res2)
	mustOK(t, err)
	if capturedDirs[0] == capturedDirs[1] {
		t.Fatalf("expected different working dirs across turns, both %s", capturedDirs[0])
	}
	if !slices.Contains(capturedArgv[1], "--resume") || slices.Contains(capturedArgv[1], "--session-id") {
		t.Fatalf("turn 2 argv should use --resume: %v", capturedArgv[1])
	}
	if m2.NativeSession == nil || m2.NativeSession.SessionID != cand1.SessionID ||
		m2.NativeSession.ContentSHA256 == cand1.ContentSHA256 || m2.NativeSession.Bytes <= cand1.Bytes ||
		m2.NativeSession.JobID != "job-nat-2" || m2.NativeSession.LeaseEpoch != 2 {
		t.Fatalf("turn 2 candidate unexpected: %+v", m2.NativeSession)
	}
	// Critical anti-double-count check: SeekOffset must skip turn 1 usage so only turn 2 is pushed.
	evMu.Lock()
	allEvents := slices.Clone(*events)
	evMu.Unlock()
	if len(allEvents) != 2 {
		t.Fatalf("expected exactly 2 total usage events (1 per turn, no double-count), got %d", len(allEvents))
	}
	if !strings.Contains(string(allEvents[0].Kind.Detail.Metadata), `"input_tokens":100`) ||
		!strings.Contains(string(allEvents[1].Kind.Detail.Metadata), `"input_tokens":50`) {
		t.Fatalf("usage metadata mismatch: t1=%s t2=%s", allEvents[0].Kind.Detail.Metadata, allEvents[1].Kind.Detail.Metadata)
	}

	// Symlink transcript capture must be rejected cleanly.
	symlinkMode = true
	srv.nextLease.LeaseID = "l-3"
	res3 := filepath.Join(t.TempDir(), "res3")
	j3, err := ex.Start(makeNativeGrant("job-nat-3", 1, "claude", "model-a", "spawn", &proto.NativeResumeSpec{Scope: "mission:m1/res:r1"}), res3)
	mustOK(t, err)
	<-j3.Done()
	m3, err := result.ReadMeta(res3)
	mustOK(t, err)
	if m3.NativeSession != nil {
		t.Fatalf("symlink transcript should not produce candidate: %+v", m3.NativeSession)
	}

	// Legacy grant without native_resume works identically and emits no NativeSession.
	symlinkMode = false
	srv.nextLease.LeaseID = "l-4"
	res4 := filepath.Join(t.TempDir(), "res4")
	j4, err := ex.Start(makeNativeGrant("job-legacy", 1, "claude", "model-a", "spawn", nil), res4)
	mustOK(t, err)
	<-j4.Done()
	m4, err := result.ReadMeta(res4)
	mustOK(t, err)
	if m4.NativeSession != nil {
		t.Fatalf("legacy grant should not produce NativeSession: %+v", m4.NativeSession)
	}
}

func TestNativeResumeFailClosed(t *testing.T) {
	srv := startFakeKeepServer(t)
	srv.nextKey = "sk-test-nat"
	srv.nextLease = KeepLease{LeaseID: "l-fc", EntryID: "e-1", Kind: "claude_proxy", BaseURL: "https://relay.test", APIKeyFile: "api_key"}
	nativeDir := filepath.Join(t.TempDir(), "native-sessions")
	zero := 0
	herdr := &scriptHerdr{exitCode: &zero}

	// Seed one valid cached transcript directly in nativeStore to test tamper & cross-constraint checks.
	raw := nativeJSONLTurn("sess-ok", "model-a", "msg_1", "hello", 10, 5)
	dig := "sha256:" + proto.SHA256Hex(raw)
	store := newNativeStore(nativeDir, time.Now)
	mustOK(t, store.save(nativeMeta{
		SessionID: "sess-ok", ContentSHA256: dig, Bytes: int64(len(raw)),
		Scope: "scope-A", NodeID: "node-1", Repo: "spawn", Engine: "claude", Model: "model-a",
		KeepRoute: "claude-main", KeepBaseURL: "https://relay.test", JobID: "job-origin", LeaseEpoch: 4,
	}, raw))

	ex := newNativeTestExec(t, srv, herdr, "claude", "claude-main", nativeDir, nil, nil)
	expectRefused := func(name string, target *Executor, g *proto.Grant, wantSub string) {
		t.Helper()
		_, err := target.Start(g, filepath.Join(t.TempDir(), "r"))
		if !errors.Is(err, heartbeat.ErrRefused) || !strings.Contains(err.Error(), wantSub) {
			t.Errorf("%s: got err=%v, want ErrRefused containing %q", name, err, wantSub)
		}
	}

	// 1. Unsupported engine (codex)
	exCodex := newNativeTestExec(t, srv, herdr, "codex", "codex-main", nativeDir, nil, nil)
	expectRefused("unsupported engine", exCodex, makeNativeGrant("j-codex", 1, "codex", "m", "spawn", &proto.NativeResumeSpec{Scope: "scope-A"}), "unsupported")

	// 2. Non-isolated static EngineHomes (no Keep ephemeral HOME)
	staticHome := t.TempDir()
	exStatic := newNativeTestExec(t, nil, herdr, "claude", "", nativeDir, nil, func(c *Config) {
		c.EngineHomes = map[string]string{"claude": staticHome}
	})
	expectRefused("static shared home", exStatic, makeNativeGrant("j-static", 1, "claude", "model-a", "spawn", &proto.NativeResumeSpec{Scope: "scope-A"}), "ephemeral Keep")

	// 3. Keep lease returning shared Home instead of ephemeral HOME
	srvShared := startFakeKeepServer(t)
	srvShared.nextLease = KeepLease{LeaseID: "l-shared", Kind: "claude_cli", Home: filepath.Join(srvShared.dir, "l-shared", "home")}
	exShared := newNativeTestExec(t, srvShared, herdr, "claude", "claude-main", nativeDir, nil, nil)
	expectRefused("keep shared home", exShared, makeNativeGrant("j-kshared", 1, "claude", "model-a", "spawn", &proto.NativeResumeSpec{Scope: "scope-A"}), "ephemeral Keep")

	// 4. Missing cached digest
	expectRefused("missing digest", ex, makeNativeGrant("j-miss", 1, "claude", "model-a", "spawn", &proto.NativeResumeSpec{
		Scope: "scope-A", SessionID: "sess-ok", ContentSHA256: "sha256:" + strings.Repeat("0", 64),
	}), "cached transcript")

	// 5. Cross-constraint mismatches (scope/topic, session_id, model, repo, source_job_id, source_lease_epoch)
	expectRefused("wrong scope/topic", ex, makeNativeGrant("j-scope", 1, "claude", "model-a", "spawn", &proto.NativeResumeSpec{
		Scope: "scope-OTHER", SessionID: "sess-ok", ContentSHA256: dig,
	}), "scope mismatch")
	expectRefused("wrong session_id", ex, makeNativeGrant("j-sid", 1, "claude", "model-a", "spawn", &proto.NativeResumeSpec{
		Scope: "scope-A", SessionID: "sess-other", ContentSHA256: dig,
	}), "session_id mismatch")
	expectRefused("wrong model", ex, makeNativeGrant("j-model", 1, "claude", "model-B", "spawn", &proto.NativeResumeSpec{
		Scope: "scope-A", SessionID: "sess-ok", ContentSHA256: dig,
	}), "model mismatch")
	expectRefused("wrong repo", ex, makeNativeGrant("j-repo", 1, "claude", "model-a", "other-repo", &proto.NativeResumeSpec{
		Scope: "scope-A", SessionID: "sess-ok", ContentSHA256: dig,
	}), "workspace repo mismatch")
	expectRefused("wrong source_job_id", ex, makeNativeGrant("j-sjob", 1, "claude", "model-a", "spawn", &proto.NativeResumeSpec{
		Scope: "scope-A", SessionID: "sess-ok", ContentSHA256: dig, SourceJobID: "wrong-job",
	}), "source_job_id mismatch")
	expectRefused("wrong source_lease_epoch", ex, makeNativeGrant("j-sepoch", 1, "claude", "model-a", "spawn", &proto.NativeResumeSpec{
		Scope: "scope-A", SessionID: "sess-ok", ContentSHA256: dig, SourceLeaseEpoch: 99,
	}), "source_lease_epoch mismatch")

	// 6. Tampered cached transcript file (sha256 mismatch)
	hexDig := strings.TrimPrefix(dig, "sha256:")
	tampered := append(slices.Clone(raw), []byte("\n")...)
	mustOK(t, os.WriteFile(filepath.Join(nativeDir, hexDig+".jsonl"), tampered, 0o600))
	expectRefused("tampered cache sha256", ex, makeNativeGrant("j-tamper", 1, "claude", "model-a", "spawn", &proto.NativeResumeSpec{
		Scope: "scope-A", SessionID: "sess-ok", ContentSHA256: dig,
	}), "sha256 mismatch")

	// 7. Workspace project key exceeding maxNativeProjectLen fails closed
	longL1 := filepath.Join(t.TempDir(), strings.Repeat("p", 80), strings.Repeat("q", 80), strings.Repeat("r", 40))
	mustOK(t, os.MkdirAll(longL1, 0o700))
	exLong := newNativeTestExec(t, srv, herdr, "claude", "claude-main", nativeDir, nil, func(c *Config) {
		c.Tiers = tiers.New(tiers.Config{
			L0: watchdog.NewBudget(4096), NoRAMBound: true, L1CapMB: 1 << 20, L1Roots: []string{longL1}, FloorL1: func() uint64 { return 0 },
			Statfs: func(string) (hostdisk.Usage, error) {
				return hostdisk.Usage{TotalBytes: 1 << 40, AvailBytes: 1 << 39}, nil
			},
		})
	})
	expectRefused("project key exceeds safe bound", exLong, makeNativeGrant("j-long", 1, "claude", "model-a", "spawn", &proto.NativeResumeSpec{
		Scope: "scope-A",
	}), "exceeds safe bound")

	if ex.used["agent_claude"] != 0 || exLong.used["agent_claude"] != 0 {
		t.Fatalf("refusals leaked capacity slots: ex=%v exLong=%v", ex.used, exLong.used)
	}
}

func TestNativeResumeKeepRouteSkipModelPrefixes(t *testing.T) {
	srv := startFakeKeepServer(t)
	srv.nextKey = "sk-test-nat"
	nativeDir := filepath.Join(t.TempDir(), "native-sessions")
	staticHome := t.TempDir()
	mustOK(t, os.WriteFile(filepath.Join(staticHome, "settings.json"), []byte(`{"env":{}}`), 0o600))
	pin, err := PinHome(staticHome)
	mustOK(t, err)
	t.Cleanup(pin.Close)

	zero := 0
	var (
		mu      sync.Mutex
		logBuf  bytes.Buffer
		runs    []RunTerminalReq
		skipMod = "model_api/seed-serving-dev-test-20261128"
	)
	herdr := &nativeHerdr{scriptHerdr: scriptHerdr{exitCode: &zero}}
	herdr.onRun = func(req RunTerminalReq) {
		mu.Lock()
		runs = append(runs, req)
		mu.Unlock()
	}
	withSkip := func(c *Config) {
		c.EngineHomes = map[string]string{"claude": staticHome}
		c.HomePins = map[string]HomePin{"claude": pin}
		c.KeepRouteSkipModelPrefixes = map[string][]string{"claude": {"model_api/"}}
		c.Logf = func(format string, a ...any) {
			mu.Lock()
			fmt.Fprintf(&logBuf, format+"\n", a...)
			mu.Unlock()
		}
	}
	ex := newNativeTestExec(t, srv, herdr, "claude", "claude-main", nativeDir, nil, withSkip)

	// (a) Models matching keep_route_skip_model_prefixes skip native_resume cleanly (both seed & restore specs)
	// and execute as fresh sessions on the pinned static engine-home without refusing the grant.
	for i, nr := range []*proto.NativeResumeSpec{
		{Scope: "mission:m1/res:r1"},
		{Scope: "mission:m1/res:r1", SessionID: "prev-sid", ContentSHA256: "sha256:" + strings.Repeat("c", 64), SourceJobID: "job-prev", SourceLeaseEpoch: 1},
	} {
		resDir := filepath.Join(t.TempDir(), fmt.Sprintf("res-skip-%d", i))
		j, err := ex.Start(makeNativeGrant(fmt.Sprintf("j-skip-%d", i), 1, "claude", skipMod, "spawn", nr), resDir)
		mustOK(t, err)
		<-j.Done()
		meta, err := result.ReadMeta(resDir)
		mustOK(t, err)
		if meta.ExitCode == nil || *meta.ExitCode != 0 || meta.NativeSession != nil {
			t.Fatalf("case %d: unexpected meta=%+v", i, meta)
		}
	}
	mu.Lock()
	gotRuns := slices.Clone(runs)
	logs := logBuf.String()
	mu.Unlock()
	if len(gotRuns) != 2 || len(srv.leaseRoutes) != 0 {
		t.Fatalf("runs=%d leases=%v, want 2 runs and 0 Keep leases", len(gotRuns), srv.leaseRoutes)
	}
	for i, req := range gotRuns {
		if req.Env["HOME"] != staticHome || req.Env["CLAUDE_CONFIG_DIR"] != staticHome {
			t.Fatalf("run %d env HOME=%q CLAUDE_CONFIG_DIR=%q, want %q", i, req.Env["HOME"], req.Env["CLAUDE_CONFIG_DIR"], staticHome)
		}
		if _, has := req.Env["ANTHROPIC_AUTH_TOKEN"]; has {
			t.Fatalf("run %d unexpectedly injected Keep token", i)
		}
		if !slices.Contains(req.Argv, "--session-id") || slices.Contains(req.Argv, "--resume") || slices.Contains(req.Argv, "prev-sid") {
			t.Fatalf("run %d argv=%v, want fresh --session-id without --resume/prev-sid", i, req.Argv)
		}
	}
	if want := "native_resume skipped: model " + skipMod + " bypasses Keep route"; strings.Count(logs, want) != 2 {
		t.Fatalf("logs=%q, want 2 occurrences of %q", logs, want)
	}

	// (b) Models NOT matching keep_route_skip_model_prefixes (or engines without keep_routes) MUST still fail closed
	// when Keep ephemeral claude_proxy HOME is missing or invalid.
	srv.leases = []KeepLease{
		{LeaseID: "l-shared", Kind: "claude_cli", Home: filepath.Join(srv.dir, "l-shared", "home")},
		{LeaseID: "l-codex", Kind: "codex_proxy", BaseURL: "https://relay.test", APIKeyFile: "api_key"},
	}
	for _, name := range []string{"shared home lease", "non-anthropic lease"} {
		if _, err := ex.Start(makeNativeGrant("j-fc-"+name, 1, "claude", "claude-opus-5-5", "spawn", &proto.NativeResumeSpec{Scope: "mission:m1/res:r1"}), filepath.Join(t.TempDir(), "r")); !errors.Is(err, heartbeat.ErrRefused) || !strings.Contains(err.Error(), "ephemeral Keep") {
			t.Fatalf("%s: got err=%v, want ErrRefused containing ephemeral Keep", name, err)
		}
	}
	directJob := &Job{
		e:  ex,
		g:  &proto.Grant{JobID: "j-direct", LeaseEpoch: 1},
		in: proto.AgentGrantInputs{Engine: "claude", Model: "claude-opus-5-5", PromptMode: "oneshot", Workspace: &proto.AgentWorkspace{Repo: "spawn", Base: strings.Repeat("a", 40)}, NativeResume: &proto.NativeResumeSpec{Scope: "mission:m1/res:r1"}},
		r2: &r2{unattended: true, jail: ex.jail, home: staticHome},
	}
	if err := directJob.prepareNative(); err == nil || !strings.Contains(err.Error(), "ephemeral Keep") {
		t.Fatalf("non-skipped model without Keep state: prepareNative() = %v, want ephemeral Keep error", err)
	}
	exNoKeepRoute := newNativeTestExec(t, nil, herdr, "claude", "", nativeDir, nil, withSkip)
	if _, err := exNoKeepRoute.Start(makeNativeGrant("j-noroute", 1, "claude", skipMod, "spawn", &proto.NativeResumeSpec{Scope: "mission:m1/res:r1"}), filepath.Join(t.TempDir(), "r")); !errors.Is(err, heartbeat.ErrRefused) || !strings.Contains(err.Error(), "ephemeral Keep") {
		t.Fatalf("no keep_routes configured: got err=%v, want ErrRefused containing ephemeral Keep", err)
	}
}

func TestNativeStorePrune(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "store")
	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	ns := newNativeStore(dir, func() time.Time { return now })
	ns.maxEntries = 2
	ns.maxAge = 24 * time.Hour

	saveOne := func(sid string, age time.Duration) string {
		data := nativeJSONLTurn(sid, "m", "msg_"+sid, "hi", 1, 1)
		dig := "sha256:" + proto.SHA256Hex(data)
		mustOK(t, ns.save(nativeMeta{SessionID: sid, ContentSHA256: dig, Bytes: int64(len(data)), Scope: "s", Engine: "claude"}, data))
		h := strings.TrimPrefix(dig, "sha256:")
		mt := now.Add(-age)
		_ = os.Chtimes(filepath.Join(dir, h+".jsonl"), mt, mt)
		_ = os.Chtimes(filepath.Join(dir, h+".meta.json"), mt, mt)
		return dig
	}
	d1 := saveOne("s1", 48*time.Hour) // older than maxAge
	d2 := saveOne("s2", 2*time.Hour)
	d3 := saveOne("s3", 1*time.Hour)
	// Stale .part and orphan .jsonl
	stalePart := filepath.Join(dir, "stale.part")
	orphan := filepath.Join(dir, strings.Repeat("f", 64)+".jsonl")
	mustOK(t, os.WriteFile(stalePart, []byte("x"), 0o600))
	oldT := now.Add(-2 * time.Hour)
	_ = os.Chtimes(stalePart, oldT, oldT)
	mustOK(t, os.WriteFile(orphan, []byte("x"), 0o600))

	d4 := saveOne("s4", 0) // triggers prune: drops d1 (expired), d2 (LRU over cap 2), stalePart, orphan
	if _, _, err := ns.load(d1); err == nil {
		t.Error("expired d1 not pruned")
	}
	if _, _, err := ns.load(d2); err == nil {
		t.Error("oldest over-cap d2 not evicted")
	}
	if _, _, err := ns.load(d3); err != nil {
		t.Errorf("recent d3 unexpectedly evicted: %v", err)
	}
	if _, _, err := ns.load(d4); err != nil {
		t.Errorf("newest d4 missing: %v", err)
	}
	if _, err := os.Stat(stalePart); !os.IsNotExist(err) {
		t.Error("stale .part not cleaned")
	}
	if _, err := os.Stat(orphan); !os.IsNotExist(err) {
		t.Error("orphan .jsonl not cleaned")
	}
}
