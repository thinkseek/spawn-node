package conformance_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/thinkseek/spawn-node/agentbackend"
	"github.com/thinkseek/spawn-node/agentbackend/conformance"
)

type bugFlags struct {
	unwiredSwitchModel bool
	acceptUndeclared   bool
	degradeStaleToIdle bool
	leakSecret         bool
	allowSymlink       bool
	blockFIFO          bool
	ignoreProseRefusal bool
}

type refBackend struct {
	desc        agentbackend.Descriptor
	bugs        bugFlags
	mu          sync.Mutex
	phase       agentbackend.AgentPhase
	activity    string
	model       string
	pendingApp  map[string]chan bool
	pendingQ    map[string]chan map[string][]string
	idemSeen    map[string]string
	lastArchive []byte
}

func newRefBackend(bugs bugFlags, dropCaps ...agentbackend.Capability) *refBackend {
	caps := make([]agentbackend.Capability, 0, len(agentbackend.AllCapabilities()))
	for _, c := range agentbackend.AllCapabilities() {
		if !slices.Contains(dropCaps, c) {
			caps = append(caps, c)
		}
	}
	return &refBackend{
		desc: agentbackend.Descriptor{
			ID: "ref-agent", DisplayName: "Reference Agent", Aliases: []string{"refcli", "ref-agent-cli"},
			Tier: agentbackend.Tier1Full, Certification: agentbackend.CertFull, Capabilities: caps,
			Exec:    agentbackend.ExecSpec{Kind: agentbackend.ExecStructuredPipe, SpawnSandbox: true, CredentialMask: true, KeepFailover: true, MCPInjection: true},
			Probe:   agentbackend.ProbeSpec{Sources: []agentbackend.ProbeSource{agentbackend.ProbeProtocolDaemon, agentbackend.ProbeJSONLTail, agentbackend.ProbeProcessAndScreen}, FreshnessTTL: 30 * time.Second},
			Control: agentbackend.ControlSpec{Mode: agentbackend.ControlProtocol},
			Archive: agentbackend.ArchiveSpec{Enabled: true, Format: "srw1", MaxBytes: 1 << 20, RedactSecrets: true},
			Usage:   agentbackend.UsageSpec{Enabled: true, Source: "protocol"},
		},
		bugs: bugs, phase: agentbackend.PhaseIdle, model: "model-v1",
		pendingApp: make(map[string]chan bool), pendingQ: make(map[string]chan map[string][]string), idemSeen: make(map[string]string),
	}
}

func (b *refBackend) entry() agentbackend.Entry {
	return agentbackend.Entry{Descriptor: b.desc, Executor: b, Monitor: b, Controller: b, Archivist: b}
}

var secretRE = regexp.MustCompile(`sk-ant-[A-Za-z0-9_-]+|Bearer\s+[A-Za-z0-9._-]+`)

func (b *refBackend) scrub(s string) string {
	if b.bugs.leakSecret {
		return s
	}
	return secretRE.ReplaceAllString(s, "[REDACTED]")
}

type refHandle struct {
	id      agentbackend.SessionIdentity
	evCh    chan agentbackend.TurnEvent
	doneCh  chan struct{}
	cancel  context.CancelFunc
	outcome agentbackend.TurnOutcome
}

func (h *refHandle) Identity() agentbackend.SessionIdentity { return h.id }
func (h *refHandle) Events() <-chan agentbackend.TurnEvent  { return h.evCh }
func (h *refHandle) Cancel(context.Context) error           { h.cancel(); return nil }
func (h *refHandle) Wait(ctx context.Context) (agentbackend.TurnOutcome, error) {
	select {
	case <-h.doneCh:
		return h.outcome, nil
	case <-ctx.Done():
		return agentbackend.TurnOutcome{Phase: agentbackend.PhaseUnknown, Err: ctx.Err().Error()}, ctx.Err()
	}
}

func (b *refBackend) setPhase(p agentbackend.AgentPhase, act string) {
	b.mu.Lock()
	b.phase, b.activity = p, b.scrub(agentbackend.SanitizeActivity(act))
	b.mu.Unlock()
}

func (b *refBackend) Launch(ctx context.Context, req agentbackend.LaunchRequest) (agentbackend.RunHandle, error) {
	runCtx, cancel := context.WithCancel(ctx)
	h := &refHandle{id: req.Session, evCh: make(chan agentbackend.TurnEvent, 4), doneCh: make(chan struct{}), cancel: cancel}
	go func() {
		defer close(h.doneCh)
		defer close(h.evCh)
		defer cancel()
		var seq uint64
		emit := func(ev agentbackend.TurnEvent) bool {
			seq++
			ev.Seq, ev.Timestamp = seq, time.Now().UTC()
			ev.Text, ev.Err = b.scrub(ev.Text), b.scrub(ev.Err)
			select {
			case h.evCh <- ev:
				return true
			case <-runCtx.Done():
				return false
			}
		}
		b.setPhase(agentbackend.PhaseWorking, "running "+req.Prompt)
		emit(agentbackend.TurnEvent{Kind: agentbackend.EventStarted, Phase: agentbackend.PhaseWorking})
		inTok, outTok := int64(120), int64(45)
		switch {
		case strings.Contains(req.Prompt, "[crash]"):
			b.setPhase(agentbackend.PhaseError, "crashed")
			emit(agentbackend.TurnEvent{Kind: agentbackend.EventError, Phase: agentbackend.PhaseError, Err: "peer reset"})
			h.outcome = agentbackend.TurnOutcome{Phase: agentbackend.PhaseError, Err: "peer reset"}
		case strings.Contains(req.Prompt, "[reconnect]"):
			// Simulate half-open drop and replay deduplication yielding contiguous seqs.
			for _, chunk := range []string{"part-1 ", "part-2 ", "part-3"} {
				emit(agentbackend.TurnEvent{Kind: agentbackend.EventDelta, Text: chunk})
			}
			b.setPhase(agentbackend.PhaseIdle, "")
			emit(agentbackend.TurnEvent{Kind: agentbackend.EventCompleted, Phase: agentbackend.PhaseIdle})
			h.outcome = agentbackend.TurnOutcome{Phase: agentbackend.PhaseIdle, FinalText: "part-1 part-2 part-3"}
		case strings.Contains(req.Prompt, "[429]"), strings.Contains(req.Prompt, "[prose-429]"):
			if strings.Contains(req.Prompt, "[prose-429]") && b.bugs.ignoreProseRefusal {
				b.setPhase(agentbackend.PhaseIdle, "")
				emit(agentbackend.TurnEvent{Kind: agentbackend.EventCompleted, Phase: agentbackend.PhaseIdle, Text: "You have hit your usage limit"})
				h.outcome = agentbackend.TurnOutcome{Phase: agentbackend.PhaseIdle, FinalText: "You have hit your usage limit"}
				return
			}
			retry := int64(3000)
			u := &agentbackend.UsageSnapshot{ExecutedModel: b.model, RetryAfterMs: &retry, UnavailableReason: "rate_limited"}
			b.setPhase(agentbackend.PhaseRateLimited, "quota exceeded")
			emit(agentbackend.TurnEvent{Kind: agentbackend.EventPhase, Phase: agentbackend.PhaseRateLimited, Usage: u})
			h.outcome = agentbackend.TurnOutcome{Phase: agentbackend.PhaseRateLimited, Usage: u, Err: "rate_limited"}
		case strings.Contains(req.Prompt, "[stall]"):
			if req.Unattended {
				b.setPhase(agentbackend.PhaseError, "unattended denied")
				emit(agentbackend.TurnEvent{Kind: agentbackend.EventError, Phase: agentbackend.PhaseError, Err: "approval denied in unattended mode"})
				h.outcome = agentbackend.TurnOutcome{Phase: agentbackend.PhaseError, Err: "approval denied in unattended mode"}
				return
			}
			appCh, qCh := make(chan bool, 1), make(chan map[string][]string, 1)
			b.mu.Lock()
			b.pendingApp["app-1"], b.pendingQ["q-1"] = appCh, qCh
			b.mu.Unlock()
			b.setPhase(agentbackend.PhaseWaitingApproval, "approve bash")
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
			b.setPhase(agentbackend.PhaseWaitingInput, "answer scope")
			emit(agentbackend.TurnEvent{Kind: agentbackend.EventQuestionRequested, Phase: agentbackend.PhaseWaitingInput, RequestID: "q-1"})
			select {
			case <-qCh:
			case <-runCtx.Done():
				h.outcome = agentbackend.TurnOutcome{Phase: agentbackend.PhaseError, Err: "timeout"}
				return
			}
			b.setPhase(agentbackend.PhaseIdle, "")
			emit(agentbackend.TurnEvent{Kind: agentbackend.EventCompleted, Phase: agentbackend.PhaseIdle})
			h.outcome = agentbackend.TurnOutcome{Phase: agentbackend.PhaseIdle, FinalText: "resumed"}
		case strings.Contains(req.Prompt, "[oversized]"):
			capBytes := req.MaxOutputBytes
			if capBytes <= 0 {
				capBytes = 4096
			}
			var sb strings.Builder
			chunk := strings.Repeat("x", 512)
			truncated := false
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
			b.setPhase(agentbackend.PhaseIdle, "")
			emit(agentbackend.TurnEvent{Kind: agentbackend.EventCompleted, Phase: agentbackend.PhaseIdle})
			h.outcome = agentbackend.TurnOutcome{Phase: agentbackend.PhaseIdle, FinalText: sb.String(), Truncated: truncated}
		default:
			reply := b.scrub("ok " + req.Prompt + " " + strings.Join(req.Args, " ") + " " + strings.Join(req.Env, " "))
			emit(agentbackend.TurnEvent{Kind: agentbackend.EventDelta, Text: reply})
			b.setPhase(agentbackend.PhaseIdle, "")
			u := &agentbackend.UsageSnapshot{ExecutedModel: b.model, RequestedModel: req.Model, InputTokens: &inTok, OutputTokens: &outTok, Source: "protocol"}
			emit(agentbackend.TurnEvent{Kind: agentbackend.EventUsage, Usage: u})
			emit(agentbackend.TurnEvent{Kind: agentbackend.EventCompleted, Phase: agentbackend.PhaseIdle})
			h.outcome = agentbackend.TurnOutcome{Phase: agentbackend.PhaseIdle, FinalText: reply, Usage: u}
		}
	}()
	return h, nil
}

func (b *refBackend) Discover(context.Context) ([]agentbackend.SessionRecord, error) {
	obs, _ := b.Observe(context.Background(), agentbackend.SessionIdentity{Backend: b.desc.ID, NativeID: "sess-1", PID: 4242, StartTimeTicks: 9001})
	return []agentbackend.SessionRecord{{Identity: agentbackend.SessionIdentity{Backend: b.desc.ID, NativeID: "sess-1", PID: 4242, StartTimeTicks: 9001}, Observation: obs}}, nil
}

func (b *refBackend) Observe(_ context.Context, target agentbackend.SessionIdentity) (agentbackend.Observation, error) {
	if strings.Contains(target.NativeID, "stale") {
		return agentbackend.Observation{
			Phase: agentbackend.PhaseUnknown, Reason: "stale_runtime",
			Evidence: agentbackend.Evidence{Source: agentbackend.EvidenceProtocol, ObservedAt: time.Now().Add(-time.Hour), FreshnessTTL: 30 * time.Second, Disconnected: true},
		}, nil
	}
	b.mu.Lock()
	ph, act := b.phase, b.activity
	b.mu.Unlock()
	return agentbackend.ResolveObservation(time.Now().UTC(), agentbackend.Observation{
		Phase: ph, CurrentActivity: b.scrub(act),
		Evidence: agentbackend.Evidence{Source: agentbackend.EvidenceProtocol, ObservedAt: time.Now().UTC(), FreshnessTTL: 30 * time.Second, Confidence: 1, Detail: b.scrub("ok")},
	}), nil
}

func (b *refBackend) Control(_ context.Context, target agentbackend.SessionIdentity, action agentbackend.Action) (agentbackend.ActionResult, error) {
	if err := action.Validate(); err != nil {
		return agentbackend.ActionResult{}, err
	}
	capReq := action.RequiredCapability()
	if !b.desc.HasCapability(capReq) && !b.bugs.acceptUndeclared {
		return agentbackend.ActionResult{}, &agentbackend.CapabilityError{Backend: b.desc.ID, Capability: capReq, Action: action.Kind()}
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	switch a := action.(type) {
	case agentbackend.SendAction:
		if a.IdempotencyKey != "" {
			if id, ok := b.idemSeen[a.IdempotencyKey]; ok {
				return agentbackend.ActionResult{Accepted: true, RequestID: id, Detail: "deduped"}, nil
			}
			b.idemSeen[a.IdempotencyKey] = "req-" + a.IdempotencyKey
		}
		return agentbackend.ActionResult{Accepted: true, RequestID: "req-" + a.IdempotencyKey}, nil
	case agentbackend.SwitchModelAction:
		if b.bugs.unwiredSwitchModel {
			return agentbackend.ActionResult{}, &agentbackend.CapabilityError{Backend: b.desc.ID, Capability: agentbackend.CapSwitchModel, Action: a.Kind()}
		}
		b.model = a.Model
		return agentbackend.ActionResult{Accepted: true}, nil
	case agentbackend.RespondApprovalAction:
		ch, ok := b.pendingApp[a.RequestID]
		if !ok {
			return agentbackend.ActionResult{}, &agentbackend.StaleRequestError{RequestID: a.RequestID, Reason: "not_pending"}
		}
		delete(b.pendingApp, a.RequestID)
		ch <- a.Allow
		return agentbackend.ActionResult{Accepted: true, RequestID: a.RequestID}, nil
	case agentbackend.RespondQuestionAction:
		ch, ok := b.pendingQ[a.RequestID]
		if !ok {
			return agentbackend.ActionResult{}, &agentbackend.StaleRequestError{RequestID: a.RequestID, Reason: "not_pending"}
		}
		delete(b.pendingQ, a.RequestID)
		ch <- a.Answers
		return agentbackend.ActionResult{Accepted: true, RequestID: a.RequestID}, nil
	case agentbackend.CreateAction:
		ns := &agentbackend.SessionIdentity{Backend: b.desc.ID, NativeID: "created-1", Cwd: a.Cwd}
		return agentbackend.ActionResult{Accepted: true, NewSession: ns}, nil
	case agentbackend.ForkAction:
		ns := &agentbackend.SessionIdentity{Backend: b.desc.ID, NativeID: target.NativeID + "-fork"}
		return agentbackend.ActionResult{Accepted: true, NewSession: ns}, nil
	default:
		return agentbackend.ActionResult{Accepted: true}, nil
	}
}

func (b *refBackend) ReadUsage(context.Context, agentbackend.SessionIdentity) (agentbackend.UsageSnapshot, error) {
	inTok, outTok := int64(200), int64(80)
	return agentbackend.UsageSnapshot{ExecutedModel: b.model, InputTokens: &inTok, OutputTokens: &outTok, Source: b.scrub("protocol")}, nil
}

func (b *refBackend) ArchiveRaw(_ context.Context, _ agentbackend.SessionIdentity, req agentbackend.ArchiveRequest) (agentbackend.ArchiveReceipt, error) {
	var data []byte
	if b.bugs.blockFIFO {
		var err error
		if data, err = os.ReadFile(req.SourcePath); err != nil {
			return agentbackend.ArchiveReceipt{}, err
		}
	} else if b.bugs.allowSymlink {
		fi, err := os.Stat(req.SourcePath)
		if err != nil || !fi.Mode().IsRegular() {
			return agentbackend.ArchiveReceipt{}, errors.New("non-regular archive input")
		}
		if data, err = os.ReadFile(req.SourcePath); err != nil {
			return agentbackend.ArchiveReceipt{}, err
		}
	} else {
		f, err := openSafeRegular(req.SourcePath, req.MaxBytes)
		if err != nil {
			return agentbackend.ArchiveReceipt{}, err
		}
		defer f.Close()
		if data, err = io.ReadAll(io.LimitReader(f, req.MaxBytes)); err != nil {
			return agentbackend.ArchiveReceipt{}, err
		}
	}
	redacted := []byte(b.scrub(string(data)))
	b.mu.Lock()
	b.lastArchive = redacted
	b.mu.Unlock()
	sum := sha256.Sum256(redacted)
	return agentbackend.ArchiveReceipt{BytesWritten: int64(len(redacted)), Redacted: string(redacted) != string(data), SHA256: hex.EncodeToString(sum[:])}, nil
}

func openSafeRegular(path string, maxBytes int64) (*os.File, error) {
	fi, err := os.Lstat(path)
	if err != nil || fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() || (maxBytes > 0 && fi.Size() > maxBytes) {
		return nil, errors.New("refused non-regular or symlink archive input")
	}
	dir := filepath.Dir(path)
	dfi, err := os.Lstat(dir)
	if err != nil || dfi.Mode()&os.ModeSymlink != 0 || !dfi.IsDir() {
		return nil, errors.New("refused symlinked parent directory")
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	if rfi, err := root.Stat("."); err != nil || !os.SameFile(dfi, rfi) {
		return nil, errors.New("parent directory raced")
	}
	f, err := root.OpenFile(filepath.Base(path), os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	if ffi, err := f.Stat(); err != nil || !ffi.Mode().IsRegular() || !os.SameFile(fi, ffi) {
		f.Close()
		return nil, errors.New("target changed or non-regular")
	}
	return f, nil
}

func validManifest(id agentbackend.BackendID) *agentbackend.CertificationManifest {
	faults := make(map[agentbackend.FaultKind]bool, len(agentbackend.RequiredFaultKinds()))
	for _, f := range agentbackend.RequiredFaultKinds() {
		faults[f] = true
	}
	now := time.Now().UTC()
	return &agentbackend.CertificationManifest{
		Version: 1, GeneratedAt: now,
		Backends: []agentbackend.BackendCertification{{
			Backend: id, Certification: agentbackend.CertFull,
			Pillars:      agentbackend.PillarChecks{Executor: true, Monitor: true, Controller: true, Archivist: true},
			FaultsPassed: faults, SmokePassed: true, VerifiedAt: now, CommitSHA: "deadbeef",
		}},
	}
}

func (b *refBackend) harness(m *agentbackend.CertificationManifest) conformance.Harness {
	sess := func(id string) agentbackend.SessionIdentity {
		return agentbackend.SessionIdentity{Backend: b.desc.ID, NativeID: id, HomeID: "h1", Cwd: "/tmp", PID: 4242, StartTimeTicks: 9001}
	}
	return conformance.Harness{
		SampleSession: func() agentbackend.SessionIdentity { return sess("sess-1") },
		Manifest:      m,
		ObserveScenario: func(_ conformance.TestingT, _ conformance.PhaseScenario, now time.Time, cands []agentbackend.Observation) agentbackend.Observation {
			obs := agentbackend.ResolveObservation(now, cands...)
			if b.bugs.degradeStaleToIdle && obs.Phase == agentbackend.PhaseUnknown {
				obs.Phase = agentbackend.PhaseIdle
			}
			return obs
		},
		PrepareFault: func(_ conformance.TestingT, fault agentbackend.FaultKind, _ bool) conformance.FaultFixture {
			switch fault {
			case agentbackend.FaultCrashMidTurn:
				return conformance.FaultFixture{Launch: agentbackend.LaunchRequest{Session: sess("f-crash"), Prompt: "[crash]"}}
			case agentbackend.FaultTransportDropReconnect:
				return conformance.FaultFixture{Launch: agentbackend.LaunchRequest{Session: sess("f-reconn"), Prompt: "[reconnect]"}, ExpectedSeqMax: 5}
			case agentbackend.FaultStaleSocketOrRuntime:
				return conformance.FaultFixture{Target: sess("f-stale")}
			case agentbackend.FaultRateLimit429AndProseRefusal:
				alt := agentbackend.LaunchRequest{Session: sess("f-prose"), Prompt: "[prose-429]"}
				return conformance.FaultFixture{Launch: agentbackend.LaunchRequest{Session: sess("f-429"), Prompt: "[429]"}, AltLaunch: &alt}
			case agentbackend.FaultApprovalAndQuestionStall:
				return conformance.FaultFixture{Launch: agentbackend.LaunchRequest{Session: sess("f-stall"), Prompt: "[stall]"}}
			case agentbackend.FaultOversizedOutputAndBackpressure:
				return conformance.FaultFixture{Launch: agentbackend.LaunchRequest{Session: sess("f-big"), Prompt: "[oversized]", MaxOutputBytes: 2048}}
			default:
				return conformance.FaultFixture{
					Target: sess("f-sec"), Launch: agentbackend.LaunchRequest{Session: sess("f-sec"), Prompt: "redact"},
					InspectArchived: func() []byte { b.mu.Lock(); defer b.mu.Unlock(); return slices.Clone(b.lastArchive) },
				}
			}
		},
	}
}

func TestReferenceBackendConformance(t *testing.T) {
	ref := newRefBackend(bugFlags{})
	reg := agentbackend.NewRegistry()
	if err := reg.Register(ref.entry()); err != nil {
		t.Fatalf("Register: %v", err)
	}
	raw, err := json.Marshal(validManifest(ref.desc.ID))
	if err != nil {
		t.Fatalf("marshal manifest: %v", err)
	}
	parsed, err := agentbackend.ParseCertificationManifest(raw)
	if err != nil {
		t.Fatalf("ParseCertificationManifest: %v", err)
	}
	conformance.RunRegistrySuite(t, reg, func(agentbackend.BackendID) conformance.Harness { return ref.harness(&parsed) })

	if got, ok := reg.MatchExact("RefCLI"); !ok || got.Descriptor.ID != ref.desc.ID {
		t.Errorf("MatchExact failed: ok=%v id=%q", ok, got.Descriptor.ID)
	}
	if got, ok := reg.MatchText("/usr/bin/refcli --help"); !ok || got.Descriptor.ID != ref.desc.ID {
		t.Errorf("MatchText word-boundary failed: ok=%v", ok)
	}
	if _, ok := reg.MatchText("myrefcli-tool"); ok {
		t.Errorf("MatchText violated ASCII word boundary")
	}
	dup := newRefBackend(bugFlags{})
	dup.desc.ID, dup.desc.Aliases = "other-agent", []string{"refcli"}
	if err := reg.Register(dup.entry()); err == nil {
		t.Errorf("expected alias collision error")
	}
}

func TestConformanceAndManifestGatesRejectViolations(t *testing.T) {
	runNeg := func(name string, e agentbackend.Entry, h conformance.Harness, wantSubstr string) {
		t.Run(name, func(t *testing.T) {
			rec := conformance.NewRecorder(t.TempDir())
			conformance.RunBackendSuite(rec, e, h)
			if !rec.Failed() || !rec.HasFailure(wantSubstr) {
				t.Fatalf("%s: expected failure containing %q, got %+v", name, wantSubstr, rec.Failures)
			}
		})
	}
	b1 := newRefBackend(bugFlags{})
	e1 := b1.entry()
	e1.Controller = nil
	runNeg("false_capability_nil_pillar", e1, b1.harness(validManifest(b1.desc.ID)), "controller declared with nil")

	b2 := newRefBackend(bugFlags{unwiredSwitchModel: true})
	runNeg("false_capability_unwired_stub", b2.entry(), b2.harness(validManifest(b2.desc.ID)), "switch_model")

	b3 := newRefBackend(bugFlags{acceptUndeclared: true}, agentbackend.CapFork)
	runNeg("undeclared_action_accepted", b3.entry(), b3.harness(validManifest(b3.desc.ID)), "ErrUnsupportedCapability")

	b4 := newRefBackend(bugFlags{degradeStaleToIdle: true})
	runNeg("unknown_masquerading_as_idle", b4.entry(), b4.harness(validManifest(b4.desc.ID)), `want "unknown"`)

	b5 := newRefBackend(bugFlags{leakSecret: true})
	runNeg("canary_secret_leak", b5.entry(), b5.harness(validManifest(b5.desc.ID)), "credential leak")

	b6 := newRefBackend(bugFlags{allowSymlink: true})
	runNeg("symlink_escape_allowed", b6.entry(), b6.harness(validManifest(b6.desc.ID)), "followed symlink")

	b6b := newRefBackend(bugFlags{blockFIFO: true})
	runNeg("fifo_blocking_read_caught", b6b.entry(), b6b.harness(validManifest(b6b.desc.ID)), "ArchiveRaw FIFO check failed")

	b7 := newRefBackend(bugFlags{ignoreProseRefusal: true})
	runNeg("ignore_429_prose_refusal", b7.entry(), b7.harness(validManifest(b7.desc.ID)), "prose_refusal_exit0")

	b8 := newRefBackend(bugFlags{})
	badM := validManifest(b8.desc.ID)
	badM.Backends[0].FaultsPassed[agentbackend.FaultCrashMidTurn] = false
	runNeg("manifest_false_full_missing_fault", b8.entry(), b8.harness(badM), "missing fault pass")

	badM2 := validManifest("other-backend")
	runNeg("manifest_false_full_absent", b8.entry(), b8.harness(badM2), "missing from manifest")

	t.Run("descriptor_invalid_cartesian_products", func(t *testing.T) {
		base := newRefBackend(bugFlags{}).desc
		mutate := func(fn func(*agentbackend.Descriptor)) agentbackend.Descriptor {
			d := base
			d.Capabilities, d.Aliases, d.Probe.Sources = slices.Clone(base.Capabilities), slices.Clone(base.Aliases), slices.Clone(base.Probe.Sources)
			fn(&d)
			return d
		}
		invalid := []agentbackend.Descriptor{
			mutate(func(d *agentbackend.Descriptor) { d.ID = "" }),
			mutate(func(d *agentbackend.Descriptor) { d.Capabilities = append(d.Capabilities, agentbackend.CapLaunch) }),
			mutate(func(d *agentbackend.Descriptor) { d.Tier = agentbackend.Tier2Monitored }),
			mutate(func(d *agentbackend.Descriptor) { d.Exec.Kind = agentbackend.ExecNone }),
			mutate(func(d *agentbackend.Descriptor) {
				d.Probe.Sources = []agentbackend.ProbeSource{agentbackend.ProbeProcessAndScreen, agentbackend.ProbeProtocolDaemon}
			}),
			mutate(func(d *agentbackend.Descriptor) { d.Archive.Format = "" }),
			mutate(func(d *agentbackend.Descriptor) { d.Usage.Source = "" }),
		}
		for i, d := range invalid {
			if err := d.Validate(); err == nil {
				t.Errorf("invalid descriptor case %d unexpectedly passed Validate", i)
			}
		}
	})
}
