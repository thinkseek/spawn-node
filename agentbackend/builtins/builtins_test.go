package builtins_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/thinkseek/spawn-node/agentbackend"
	"github.com/thinkseek/spawn-node/agentbackend/builtins"
	"github.com/thinkseek/spawn-node/agentbackend/conformance"
	"github.com/thinkseek/spawn-node/agentexec"
	"github.com/thinkseek/spawn-node/agentobs"
	"github.com/thinkseek/spawn-node/proto"
)

type testEnv struct {
	local      string
	mu         sync.Mutex
	pendingApp map[string]chan bool
	pendingQ   map[string]chan map[string][]string
}

type testWorld struct {
	observe  *agentexec.ObserveBackend
	envs     map[agentbackend.BackendID]*testEnv
	mu       sync.Mutex
	archived map[agentbackend.BackendID][]byte
}

type paneSpec struct {
	id             agentbackend.BackendID
	local, cwd     string
	command, title string
	pid            uint32
}

func paneSpecs() []paneSpec {
	canary := conformance.CanaryAnthropicKey + " " + conformance.CanaryBearerToken
	return []paneSpec{
		{builtins.ClaudeID, "tmux-p1", "/tmp/claude", "claude", "claude " + canary, 101},
		{builtins.CodexID, "tmux-p2", "/tmp/codex", "codex", "codex " + canary, 102},
		{builtins.ACPID, "tmux-p3", "/tmp/agy", "agy", "agy " + canary, 103},
		{builtins.T3ID, "tmux-p4", "/tmp/t3", "bash", "T3 Code · demo " + canary, 104},
		{builtins.PTYID, "tmux-p5", "/tmp/pty", "bash", "shell " + canary, 105},
	}
}

func fakeTail(agent, _ string) string {
	switch agent {
	case "claude":
		return "{\"type\":\"user\"}\n"
	case "codex":
		return "{\"type\":\"event_msg\",\"payload\":{\"type\":\"task_started\"}}\n"
	case "agy", "antigravity":
		return "{\"status\":\"RUNNING\"}\n"
	default:
		return ""
	}
}

func newTestWorld(t *testing.T) *testWorld {
	t.Helper()
	specs := paneSpecs()
	panes := make([]agentexec.TmuxPane, 0, len(specs))
	envs := make(map[agentbackend.BackendID]*testEnv, len(specs))
	for i, ps := range specs {
		panes = append(panes, agentexec.TmuxPane{
			Local: ps.local, PaneID: "%" + strconv.Itoa(i+1), Session: "s", SessionName: "s",
			Cwd: ps.cwd, Title: ps.title, Command: ps.command, PID: ps.pid, Cols: 80, Rows: 24,
		})
		envs[ps.id] = &testEnv{local: ps.local, pendingApp: map[string]chan bool{}, pendingQ: map[string]chan map[string][]string{}}
	}
	observe := agentexec.NewObserveBackendWithOptions(agentexec.ObserveOptions{
		DiscoverHerdr: func() []string { return nil },
		ListProcesses: func(context.Context) []agentexec.HostProcess { return nil },
		ListTmux:      func(context.Context) []agentexec.TmuxPane { return panes },
		CaptureTmux:   func(context.Context, agentexec.TmuxPane) (string, error) { return "", nil },
		SendTmuxText:  func(context.Context, agentexec.TmuxPane, string) error { return nil },
		SendTmuxKeys:  func(context.Context, agentexec.TmuxPane, []string) error { return nil },
		ReadAgentTail: fakeTail,
	})
	return &testWorld{observe: observe, envs: envs, archived: map[agentbackend.BackendID][]byte{}}
}

func (e *testEnv) rpc(ob *agentexec.ObserveBackend) builtins.RPCFunc {
	return func(ctx context.Context, local string, scope proto.BridgeScope, cmd proto.BridgeRpcCommand) (*proto.BridgeRpcResult, *proto.BridgeRpcError) {
		if cmd.Method != "terminal.respond" {
			return ob.Rpc(ctx, local, scope, cmd)
		}
		e.mu.Lock()
		defer e.mu.Unlock()
		if cmd.Decision != "" {
			ch, ok := e.pendingApp[cmd.RequestID]
			if !ok {
				return nil, &proto.BridgeRpcError{Status: 404, Kind: "not_found", Message: "approval request not pending"}
			}
			delete(e.pendingApp, cmd.RequestID)
			ch <- cmd.Decision == "accept"
			return &proto.BridgeRpcResult{Method: cmd.Method, RequestID: cmd.RequestID, Outcome: "responded"}, nil
		}
		ch, ok := e.pendingQ[cmd.RequestID]
		if !ok {
			return nil, &proto.BridgeRpcError{Status: 404, Kind: "not_found", Message: "question request not pending"}
		}
		delete(e.pendingQ, cmd.RequestID)
		ans := make(map[string][]string, len(cmd.Answers))
		for k, v := range cmd.Answers {
			if v.IsMulti() {
				ans[k] = append([]string(nil), v.Multi()...)
			} else {
				ans[k] = []string{v.Single()}
			}
		}
		ch <- ans
		return &proto.BridgeRpcResult{Method: cmd.Method, RequestID: cmd.RequestID, Outcome: "responded"}, nil
	}
}

func (w *testWorld) deps() builtins.Deps {
	specs := paneSpecs()
	execs := make(map[agentbackend.BackendID]agentbackend.Executor, len(specs))
	readers := make(map[agentbackend.BackendID]builtins.UsageReader, len(specs))
	rpcs := make(map[agentbackend.BackendID]builtins.RPCFunc, len(specs))
	readUsage := func(context.Context, agentbackend.SessionIdentity) (agentbackend.UsageSnapshot, error) {
		in, out, retry := int64(120), int64(45), int64(250)
		return agentbackend.UsageSnapshot{
			ExecutedModel: conformance.CanaryAnthropicKey, RequestedModel: "requested " + conformance.CanaryBearerToken,
			InputTokens: &in, OutputTokens: &out, RetryAfterMs: &retry,
			Source: "protocol " + conformance.CanaryAnthropicKey, UnavailableReason: conformance.CanaryBearerToken,
		}, nil
	}
	for _, ps := range specs {
		execs[ps.id] = &fakeExecutor{env: w.envs[ps.id]}
		readers[ps.id] = readUsage
		rpcs[ps.id] = w.envs[ps.id].rpc(w.observe)
	}
	return builtins.Deps{
		Observe: w.observe, Executors: execs, UsageReaders: readers, RPC: rpcs,
		ArchiveSink: func(id agentbackend.BackendID, redacted []byte) {
			w.mu.Lock()
			w.archived[id] = append([]byte(nil), redacted...)
			w.mu.Unlock()
		},
	}
}

func (w *testWorld) harnessFor(manifest *agentbackend.CertificationManifest) func(agentbackend.BackendID) conformance.Harness {
	return func(id agentbackend.BackendID) conformance.Harness {
		local := w.envs[id].local
		sess := func(native string) agentbackend.SessionIdentity {
			return agentbackend.SessionIdentity{Backend: id, NativeID: native, Cwd: "/tmp"}
		}
		return conformance.Harness{
			SampleSession: func() agentbackend.SessionIdentity { return sess(local) },
			Manifest:      manifest,
			ObserveScenario: func(_ conformance.TestingT, _ conformance.PhaseScenario, now time.Time, cands []agentbackend.Observation) agentbackend.Observation {
				return agentbackend.ResolveObservation(now, cands...)
			},
			PrepareFault: func(_ conformance.TestingT, fault agentbackend.FaultKind, _ bool) conformance.FaultFixture {
				switch fault {
				case agentbackend.FaultCrashMidTurn:
					return conformance.FaultFixture{Launch: agentbackend.LaunchRequest{Session: sess(local), Prompt: "[crash]"}}
				case agentbackend.FaultTransportDropReconnect:
					return conformance.FaultFixture{Launch: agentbackend.LaunchRequest{Session: sess(local), Prompt: "[reconnect]"}, ExpectedSeqMax: 5}
				case agentbackend.FaultStaleSocketOrRuntime:
					return conformance.FaultFixture{Target: sess("tmux-stale")}
				case agentbackend.FaultRateLimit429AndProseRefusal:
					alt := agentbackend.LaunchRequest{Session: sess(local), Prompt: "[prose-429]"}
					return conformance.FaultFixture{Launch: agentbackend.LaunchRequest{Session: sess(local), Prompt: "[429]"}, AltLaunch: &alt}
				case agentbackend.FaultApprovalAndQuestionStall:
					return conformance.FaultFixture{Launch: agentbackend.LaunchRequest{Session: sess(local), Prompt: "[stall]"}}
				case agentbackend.FaultOversizedOutputAndBackpressure:
					return conformance.FaultFixture{Launch: agentbackend.LaunchRequest{Session: sess(local), Prompt: "[oversized]", MaxOutputBytes: 2048}}
				default:
					return conformance.FaultFixture{
						Target: sess(local), Launch: agentbackend.LaunchRequest{Session: sess(local), Prompt: "redact"},
						InspectArchived: func() []byte {
							w.mu.Lock()
							defer w.mu.Unlock()
							return append([]byte(nil), w.archived[id]...)
						},
					}
				}
			},
		}
	}
}

type fakeHandle struct {
	id      agentbackend.SessionIdentity
	events  chan agentbackend.TurnEvent
	done    chan struct{}
	cancel  context.CancelFunc
	outcome agentbackend.TurnOutcome
}

func (h *fakeHandle) Identity() agentbackend.SessionIdentity { return h.id }
func (h *fakeHandle) Events() <-chan agentbackend.TurnEvent  { return h.events }
func (h *fakeHandle) Cancel(context.Context) error           { h.cancel(); return nil }
func (h *fakeHandle) Wait(ctx context.Context) (agentbackend.TurnOutcome, error) {
	select {
	case <-h.done:
		return h.outcome, nil
	case <-ctx.Done():
		return agentbackend.TurnOutcome{Phase: agentbackend.PhaseUnknown, Err: ctx.Err().Error()}, ctx.Err()
	}
}

type fakeExecutor struct{ env *testEnv }

func (e *fakeExecutor) Launch(ctx context.Context, req agentbackend.LaunchRequest) (agentbackend.RunHandle, error) {
	runCtx, cancel := context.WithCancel(ctx)
	h := &fakeHandle{id: req.Session, events: make(chan agentbackend.TurnEvent, 8), done: make(chan struct{}), cancel: cancel}
	go func() {
		defer cancel()
		defer close(h.events)
		defer close(h.done)
		var seq uint64
		emit := func(ev agentbackend.TurnEvent) bool {
			seq++
			ev.Seq, ev.Timestamp = seq, time.Now().UTC()
			ev.Text, ev.Err = agentobs.RedactString(ev.Text), agentobs.RedactString(ev.Err)
			select {
			case h.events <- ev:
				return true
			case <-runCtx.Done():
				return false
			}
		}
		emit(agentbackend.TurnEvent{Kind: agentbackend.EventStarted, Phase: agentbackend.PhaseWorking})
		fail := func(msg string) {
			emit(agentbackend.TurnEvent{Kind: agentbackend.EventError, Phase: agentbackend.PhaseError, Err: msg})
			h.outcome = agentbackend.TurnOutcome{Phase: agentbackend.PhaseError, Err: msg}
		}
		prompt := req.Prompt
		switch {
		case strings.Contains(prompt, "[crash]"):
			fail("peer reset")
		case strings.Contains(prompt, "[reconnect]"):
			for _, chunk := range []string{"part-1 ", "part-2 ", "part-3"} {
				emit(agentbackend.TurnEvent{Kind: agentbackend.EventDelta, Text: chunk})
			}
			emit(agentbackend.TurnEvent{Kind: agentbackend.EventCompleted, Phase: agentbackend.PhaseIdle})
			h.outcome = agentbackend.TurnOutcome{Phase: agentbackend.PhaseIdle, FinalText: "part-1 part-2 part-3"}
		case strings.Contains(prompt, "[429]"), strings.Contains(prompt, "[prose-429]"):
			retry := int64(3000)
			u := &agentbackend.UsageSnapshot{ExecutedModel: "fake", RetryAfterMs: &retry, UnavailableReason: "rate_limited"}
			emit(agentbackend.TurnEvent{Kind: agentbackend.EventPhase, Phase: agentbackend.PhaseRateLimited, Usage: u})
			h.outcome = agentbackend.TurnOutcome{Phase: agentbackend.PhaseRateLimited, Usage: u, Err: "rate_limited"}
		case strings.Contains(prompt, "[stall]"):
			if req.Unattended {
				fail("approval denied in unattended mode")
				return
			}
			appCh, qCh := make(chan bool, 1), make(chan map[string][]string, 1)
			e.env.mu.Lock()
			e.env.pendingApp["app-1"], e.env.pendingQ["q-1"] = appCh, qCh
			e.env.mu.Unlock()
			emit(agentbackend.TurnEvent{Kind: agentbackend.EventApprovalRequested, Phase: agentbackend.PhaseWaitingApproval, RequestID: "app-1"})
			select {
			case ok := <-appCh:
				if !ok {
					h.outcome = agentbackend.TurnOutcome{Phase: agentbackend.PhaseError, Err: "denied"}
					return
				}
			case <-runCtx.Done():
				h.outcome = agentbackend.TurnOutcome{Phase: agentbackend.PhaseError, Err: "timeout"}
				return
			}
			emit(agentbackend.TurnEvent{Kind: agentbackend.EventQuestionRequested, Phase: agentbackend.PhaseWaitingInput, RequestID: "q-1"})
			select {
			case <-qCh:
			case <-runCtx.Done():
				h.outcome = agentbackend.TurnOutcome{Phase: agentbackend.PhaseError, Err: "timeout"}
				return
			}
			emit(agentbackend.TurnEvent{Kind: agentbackend.EventCompleted, Phase: agentbackend.PhaseIdle})
			h.outcome = agentbackend.TurnOutcome{Phase: agentbackend.PhaseIdle, FinalText: "resumed"}
		case strings.Contains(prompt, "[oversized]"):
			capBytes := req.MaxOutputBytes
			if capBytes <= 0 {
				capBytes = 4096
			}
			var sb strings.Builder
			chunk, truncated := strings.Repeat("x", 512), false
			for range 64 {
				rem := int(capBytes) - sb.Len()
				if rem <= 0 {
					truncated = true
					break
				}
				piece := chunk[:min(len(chunk), rem)]
				sb.WriteString(piece)
				if !emit(agentbackend.TurnEvent{Kind: agentbackend.EventDelta, Text: piece}) {
					return
				}
			}
			emit(agentbackend.TurnEvent{Kind: agentbackend.EventCompleted, Phase: agentbackend.PhaseIdle})
			h.outcome = agentbackend.TurnOutcome{Phase: agentbackend.PhaseIdle, FinalText: sb.String(), Truncated: truncated}
		default:
			reply := agentobs.RedactString("ok " + prompt + " " + strings.Join(req.Args, " ") + " " + strings.Join(req.Env, " "))
			emit(agentbackend.TurnEvent{Kind: agentbackend.EventDelta, Text: reply})
			inTok, outTok := int64(10), int64(5)
			u := &agentbackend.UsageSnapshot{ExecutedModel: "fake", InputTokens: &inTok, OutputTokens: &outTok, Source: "protocol"}
			emit(agentbackend.TurnEvent{Kind: agentbackend.EventUsage, Usage: u})
			emit(agentbackend.TurnEvent{Kind: agentbackend.EventCompleted, Phase: agentbackend.PhaseIdle})
			h.outcome = agentbackend.TurnOutcome{Phase: agentbackend.PhaseIdle, FinalText: reply, Usage: u}
		}
	}()
	return h, nil
}

func TestBuiltinsRegistryManifestAndMatching(t *testing.T) {
	w := newTestWorld(t)
	if _, err := builtins.NewRegistry(builtins.Deps{}); err == nil {
		t.Fatal("expected error without Observe")
	}
	reg, err := builtins.NewRegistry(w.deps())
	if err != nil {
		t.Fatalf("NewRegistry: %v", err)
	}
	if len(reg.List()) != 5 {
		t.Fatalf("registered %d backends, want 5", len(reg.List()))
	}
	for _, d := range builtins.Descriptors() {
		if err := d.Validate(); err != nil {
			t.Errorf("descriptor %s: %v", d.ID, err)
		}
		if e, ok := reg.Get(d.ID); !ok || e.Monitor == nil || e.Controller == nil {
			t.Fatalf("backend %s not fully wired", d.ID)
		}
	}
	for name, want := range map[string]agentbackend.BackendID{
		"Claude_Stream": builtins.ClaudeID, "Claude-Code": builtins.ClaudeID, "codex-cli": builtins.CodexID,
		"AGY": builtins.ACPID, "t3-code": builtins.T3ID, "tmux": builtins.PTYID,
	} {
		if e, ok := reg.MatchExact(name); !ok || e.Descriptor.ID != want {
			t.Errorf("MatchExact(%q) = (%q, %v), want %q", name, e.Descriptor.ID, ok, want)
		}
	}
	for in, want := range map[string]agentbackend.BackendID{
		"/usr/local/bin/claude-code --resume": builtins.ClaudeID, "codex_app_server rpc": builtins.CodexID,
		"run agy acp": builtins.ACPID, "send to t3_code": builtins.T3ID, "attach tmux pane": builtins.PTYID,
	} {
		if e, ok := reg.MatchText(in); !ok || e.Descriptor.ID != want {
			t.Errorf("MatchText(%q) = (%q, %v), want %q", in, e.Descriptor.ID, ok, want)
		}
	}
	for _, in := range []string{"myclaude-code-tool", "codexappserver", "attacking"} {
		if e, ok := reg.MatchText(in); ok {
			t.Errorf("MatchText(%q) matched %q across word boundary", in, e.Descriptor.ID)
		}
	}
	dup, _ := reg.Get(builtins.ClaudeID)
	dup.Descriptor.ID, dup.Descriptor.Aliases = "dup-backend", []string{"tmux"}
	if err := reg.Register(dup); err == nil {
		t.Fatal("expected alias collision error")
	}

	fixed := time.Date(2026, 12, 29, 4, 0, 0, 0, time.UTC)
	manifest := builtins.BuildManifest(reg, fixed, "deadbeef")
	if err := manifest.Validate(); err != nil {
		t.Fatalf("manifest Validate: %v", err)
	}
	if err := manifest.VerifyAgainstRegistry(reg); err != nil {
		t.Fatalf("manifest VerifyAgainstRegistry: %v", err)
	}
	if manifest.Version != 1 || !manifest.GeneratedAt.Equal(fixed) || len(manifest.Backends) != 5 {
		t.Fatalf("unexpected manifest header: %+v", manifest)
	}
	for _, b := range manifest.Backends {
		e, _ := reg.Get(b.Backend)
		if b.Certification != e.Descriptor.Certification || b.CommitSHA != "deadbeef" ||
			b.SmokePassed || len(b.FaultsPassed) != 0 || !b.VerifiedAt.Equal(fixed) {
			t.Errorf("dishonest manifest entry for %s: %+v", b.Backend, b)
		}
	}
	raw, err := json.Marshal(manifest)
	if err != nil {
		t.Fatalf("marshal manifest: %v", err)
	}
	parsed, err := agentbackend.ParseCertificationManifest(raw)
	if err != nil || parsed.VerifyAgainstRegistry(reg) != nil {
		t.Fatalf("manifest roundtrip failed: err=%v parseErr=%v", err, parsed.VerifyAgainstRegistry(reg))
	}
	forged := manifest
	forged.Backends = append([]agentbackend.BackendCertification(nil), manifest.Backends...)
	forged.Backends[0].Certification = agentbackend.CertFull
	if err := forged.VerifyAgainstRegistry(reg); err == nil {
		t.Fatal("forged full certification without fault evidence was accepted")
	}
}

func TestBuiltinsAdapterSemantics(t *testing.T) {
	ctx := context.Background()
	w := newTestWorld(t)
	reg, err := builtins.NewRegistry(w.deps())
	if err != nil {
		t.Fatalf("NewRegistry: %v", err)
	}
	for _, d := range builtins.Descriptors() {
		e, _ := reg.Get(d.ID)
		recs, err := e.Monitor.Discover(ctx)
		if err != nil || len(recs) != 1 || recs[0].Identity.NativeID != w.envs[d.ID].local || recs[0].Identity.PID != 0 {
			t.Fatalf("%s Discover = %+v err=%v", d.ID, recs, err)
		}
	}
	claudeEntry, _ := reg.Get(builtins.ClaudeID)
	claudeTarget := agentbackend.SessionIdentity{Backend: builtins.ClaudeID, NativeID: w.envs[builtins.ClaudeID].local}
	ptyEntry, _ := reg.Get(builtins.PTYID)
	ptyTarget := agentbackend.SessionIdentity{Backend: builtins.PTYID, NativeID: w.envs[builtins.PTYID].local}
	obs, err := claudeEntry.Monitor.Observe(ctx, agentbackend.SessionIdentity{Backend: builtins.ClaudeID, NativeID: "tmux-missing"})
	if err != nil || obs.Phase != agentbackend.PhaseUnknown || !obs.Evidence.Disconnected {
		t.Fatalf("missing observe = %+v err=%v", obs, err)
	}
	_, err = ptyEntry.Controller.Control(ctx, ptyTarget, agentbackend.RespondApprovalAction{RequestID: "x", Allow: true})
	var capErr *agentbackend.CapabilityError
	if !errors.As(err, &capErr) || !errors.Is(err, agentbackend.ErrUnsupportedCapability) || capErr.Capability != agentbackend.CapRespondApproval {
		t.Fatalf("pty approval err = %v", err)
	}
	if _, err := claudeEntry.Controller.Control(ctx, claudeTarget, agentbackend.SwitchModelAction{Model: "m2"}); !errors.Is(err, agentbackend.ErrUnsupportedCapability) {
		t.Fatalf("switch_model err = %v", err)
	}
	if res, err := claudeEntry.Controller.Control(ctx, claudeTarget, agentbackend.InspectAction{IncludeActivity: true}); err != nil || !res.Accepted || res.Observation == nil || res.Observation.Phase != agentbackend.PhaseWorking {
		t.Fatalf("inspect = %+v err=%v", res, err)
	}
	sent, err := claudeEntry.Controller.Control(ctx, claudeTarget, agentbackend.SendAction{Text: "hello", IdempotencyKey: "idem-1"})
	sent2, err2 := claudeEntry.Controller.Control(ctx, claudeTarget, agentbackend.SendAction{Text: "hello", IdempotencyKey: "idem-1"})
	if err != nil || err2 != nil || !sent.Accepted || !sent2.Accepted || sent2.Detail != sent.Detail {
		t.Fatalf("idempotent send = %+v/%+v err=%v/%v", sent, sent2, err, err2)
	}
	if _, err := claudeEntry.Controller.Control(ctx, agentbackend.SessionIdentity{Backend: builtins.ClaudeID, NativeID: "tmux-missing"}, agentbackend.SendAction{Text: "hi"}); !errors.Is(err, agentbackend.ErrStaleRequest) {
		t.Fatalf("stale send err = %v", err)
	}
	path := filepath.Join(t.TempDir(), "session.jsonl")
	content := "log " + conformance.CanaryAnthropicKey + " " + conformance.CanaryBearerToken + "\n"
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatalf("write archive input: %v", err)
	}
	receipt, err := claudeEntry.Archivist.ArchiveRaw(ctx, claudeTarget, agentbackend.ArchiveRequest{SourcePath: path, MaxBytes: 64 << 10})
	if err != nil || !receipt.Redacted || receipt.SHA256 == "" || receipt.BytesWritten == 0 {
		t.Fatalf("ArchiveRaw = %+v err=%v", receipt, err)
	}
	w.mu.Lock()
	archived := append([]byte(nil), w.archived[builtins.ClaudeID]...)
	w.mu.Unlock()
	sum := sha256.Sum256(archived)
	if hex.EncodeToString(sum[:]) != receipt.SHA256 || strings.Contains(string(archived), conformance.CanaryAnthropicKey) ||
		strings.Contains(string(archived), conformance.CanaryBearerToken) || string(archived) == content {
		t.Fatalf("archive mismatch/leak: %q", archived)
	}
}

func TestBuiltinsConformance(t *testing.T) {
	w := newTestWorld(t)
	reg, err := builtins.NewRegistry(w.deps())
	if err != nil {
		t.Fatalf("NewRegistry: %v", err)
	}
	manifest := builtins.BuildManifest(reg, time.Now().UTC(), "test-sha")
	conformance.RunRegistrySuite(t, reg, w.harnessFor(&manifest))
}
