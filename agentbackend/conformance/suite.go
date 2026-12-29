// Package conformance implements the mandatory shared certification suite and
// 7-fault injection harness for all agentbackend implementations.
// It avoids importing "testing" directly so production dependency graphs stay
// clean while remaining directly callable with *testing.T.
package conformance

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"runtime"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/thinkseek/spawn-node/agentbackend"
)

// TestingT is the minimal *testing.T subset required by the conformance suite.
type TestingT interface {
	Helper()
	Errorf(format string, args ...any)
	Fatalf(format string, args ...any)
	Logf(format string, args ...any)
	TempDir() string
}

type Failure struct{ Check, Message string }
type abortSub struct{}

// Recorder implements TestingT to capture conformance outcomes in negative tests.
type Recorder struct {
	mu       sync.Mutex
	tempDir  string
	prefix   string
	Failures []Failure
}

func NewRecorder(tempDir string) *Recorder { return &Recorder{tempDir: tempDir} }
func (r *Recorder) Helper()                {}
func (r *Recorder) TempDir() string        { return r.tempDir }
func (r *Recorder) Logf(string, ...any)    {}
func (r *Recorder) Errorf(f string, a ...any) {
	r.mu.Lock()
	r.Failures = append(r.Failures, Failure{Check: r.prefix, Message: fmt.Sprintf(f, a...)})
	r.mu.Unlock()
}
func (r *Recorder) Fatalf(f string, a ...any) { r.Errorf(f, a...); panic(abortSub{}) }
func (r *Recorder) Failed() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.Failures) > 0
}
func (r *Recorder) HasFailure(substr string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, f := range r.Failures {
		if strings.Contains(f.Check, substr) || strings.Contains(f.Message, substr) {
			return true
		}
	}
	return false
}
func (r *Recorder) RunSub(name string, fn func(TestingT)) {
	child := &Recorder{tempDir: r.tempDir, prefix: strings.TrimPrefix(r.prefix+"/"+name, "/")}
	func() {
		defer func() {
			if v := recover(); v != nil {
				if _, ok := v.(abortSub); !ok {
					panic(v)
				}
			}
		}()
		fn(child)
	}()
	r.mu.Lock()
	r.Failures = append(r.Failures, child.Failures...)
	r.mu.Unlock()
}

func runSub(t TestingT, name string, fn func(TestingT)) {
	t.Helper()
	if rec, ok := t.(*Recorder); ok {
		rec.RunSub(name, fn)
		return
	}
	if m := reflect.ValueOf(t).MethodByName("Run"); m.IsValid() {
		mt := m.Type()
		if mt.NumIn() == 2 && mt.In(0).Kind() == reflect.String && mt.In(1).Kind() == reflect.Func && mt.In(1).NumIn() == 1 && mt.In(1).NumOut() == 0 {
			subFn := reflect.MakeFunc(mt.In(1), func(args []reflect.Value) []reflect.Value {
				if sub, ok := args[0].Interface().(TestingT); ok {
					fn(sub)
				}
				return nil
			})
			m.Call([]reflect.Value{reflect.ValueOf(name), subFn})
			return
		}
	}
	fn(t)
}

type PhaseScenario string

const (
	ScenarioProcessOnly          PhaseScenario = "process_only"
	ScenarioLogOnly              PhaseScenario = "log_only"
	ScenarioProtocolWins         PhaseScenario = "protocol_wins"
	ScenarioStaleHighPriority    PhaseScenario = "stale_high_priority"
	ScenarioDisconnectedProtocol PhaseScenario = "disconnected_protocol"
	ScenarioClockSkew            PhaseScenario = "clock_skew"
	ScenarioLogTruncation        PhaseScenario = "log_truncation"
	ScenarioDirtyActivity        PhaseScenario = "dirty_activity"
)

// FaultFixture configures inputs and hooks for one mandatory fault check.
type FaultFixture struct {
	Target          agentbackend.SessionIdentity
	Launch          agentbackend.LaunchRequest
	AltLaunch       *agentbackend.LaunchRequest // secondary case (e.g. exit-0 prose refusal)
	ExpectedSeqMax  uint64                      // expected contiguous sequence count for reconnect
	Respond         func(ctx context.Context, ev agentbackend.TurnEvent) error
	InspectArchived func() []byte
}

// Harness connects a backend implementation to the shared conformance suite.
type Harness struct {
	SampleSession   func() agentbackend.SessionIdentity
	ObserveScenario func(t TestingT, sc PhaseScenario, now time.Time, candidates []agentbackend.Observation) agentbackend.Observation
	PrepareFault    func(t TestingT, fault agentbackend.FaultKind, unattended bool) FaultFixture
	Manifest        *agentbackend.CertificationManifest
}

// RunRegistrySuite executes the shared conformance suite across every backend in reg.
func RunRegistrySuite(t TestingT, reg *agentbackend.Registry, harnessFor func(agentbackend.BackendID) Harness) {
	t.Helper()
	if reg == nil {
		t.Fatalf("conformance: nil registry")
	}
	entries := reg.List()
	if len(entries) == 0 {
		t.Fatalf("conformance: empty registry")
	}
	var manifest *agentbackend.CertificationManifest
	for _, entry := range entries {
		h := harnessFor(entry.Descriptor.ID)
		if h.Manifest != nil {
			manifest = h.Manifest
		}
		runSub(t, string(entry.Descriptor.ID), func(st TestingT) { RunBackendSuite(st, entry, h) })
	}
	if manifest != nil {
		runSub(t, "registry_manifest_gate", func(st TestingT) {
			if err := manifest.VerifyAgainstRegistry(reg); err != nil {
				st.Errorf("manifest verification failed: %v", err)
			}
		})
	}
}

// RunBackendSuite executes contract, lifecycle, 7-phase, and 7-fault checks on entry.
func RunBackendSuite(t TestingT, entry agentbackend.Entry, h Harness) {
	t.Helper()
	runSub(t, "contract", func(st TestingT) { runContractChecks(st, entry, h) })
	runSub(t, "lifecycle", func(st TestingT) { runLifecycleChecks(st, entry, h) })
	runSub(t, "phase", func(st TestingT) { runPhaseChecks(st, entry, h) })
	runSub(t, "faults", func(st TestingT) { runFaultSuite(st, entry, h) })
}

func runContractChecks(t TestingT, entry agentbackend.Entry, h Harness) {
	runSub(t, "descriptor_and_wiring", func(st TestingT) {
		if err := entry.Validate(); err != nil {
			st.Fatalf("entry.Validate failed: %v", err)
		}
		reg := agentbackend.NewRegistry()
		if err := reg.Register(entry); err != nil {
			st.Fatalf("Registry.Register failed: %v", err)
		}
		if err := reg.Register(entry); err == nil {
			st.Errorf("duplicate Registry.Register unexpectedly succeeded")
		}
	})
	runSub(t, "action_capability_contract", func(st TestingT) {
		if h.SampleSession == nil {
			return
		}
		ctx, target := context.Background(), h.SampleSession()
		if entry.Controller != nil {
			actions := []agentbackend.Action{
				agentbackend.SendAction{Text: "hi", IdempotencyKey: "contract-send"},
				agentbackend.InterruptAction{Reason: "test"}, agentbackend.ForceStopAction{Reason: "test"},
				agentbackend.RespondApprovalAction{RequestID: "r-contract", Allow: true},
				agentbackend.RespondQuestionAction{RequestID: "q-contract", Answers: map[string][]string{"k": {"v"}}},
				agentbackend.SwitchModelAction{Model: "m2"}, agentbackend.CreateAction{Cwd: "/tmp"},
				agentbackend.LifecycleAction{Op: agentbackend.LifecycleSettle},
				agentbackend.LifecycleAction{Op: agentbackend.LifecycleArchive},
				agentbackend.LifecycleAction{Op: agentbackend.LifecyclePin},
				agentbackend.LifecycleAction{Op: agentbackend.LifecycleAttach},
				agentbackend.ForkAction{FromTurn: 1}, agentbackend.InspectAction{IncludeActivity: true},
			}
			for _, a := range actions {
				_, err := entry.Controller.Control(ctx, target, a)
				if !entry.Descriptor.HasCapability(a.RequiredCapability()) {
					if !errors.Is(err, agentbackend.ErrUnsupportedCapability) {
						st.Errorf("undeclared action %s (cap %s): want ErrUnsupportedCapability, got %v", a.Kind(), a.RequiredCapability(), err)
					}
				} else if errors.Is(err, agentbackend.ErrUnsupportedCapability) {
					st.Errorf("declared action %s (cap %s) returned ErrUnsupportedCapability", a.Kind(), a.RequiredCapability())
				}
			}
		}
		if entry.Archivist != nil && entry.Descriptor.HasCapability(agentbackend.CapUsage) {
			if u, err := entry.Archivist.ReadUsage(ctx, target); errors.Is(err, agentbackend.ErrUnsupportedCapability) {
				st.Errorf("declared usage returned ErrUnsupportedCapability")
			} else if err == nil {
				if verr := u.Validate(); verr != nil {
					st.Errorf("ReadUsage invalid: %v", verr)
				}
			}
		}
	})
	runSub(t, "json_roundtrip_and_forward_compat", func(st TestingT) {
		raw, err := json.Marshal(entry.Descriptor)
		if err != nil {
			st.Fatalf("marshal descriptor: %v", err)
		}
		var got agentbackend.Descriptor
		if err := json.Unmarshal(injectUnknownJSONField(st, raw), &got); err != nil || !reflect.DeepEqual(got, entry.Descriptor) {
			st.Errorf("descriptor JSON roundtrip failed: err=%v", err)
		}
		for _, ph := range agentbackend.AllPhases() {
			b, err := json.Marshal(ph)
			var dec agentbackend.AgentPhase
			if err != nil || json.Unmarshal(b, &dec) != nil || dec != ph {
				st.Errorf("phase roundtrip %q -> %q (%v)", ph, dec, err)
			}
		}
		var badPhase agentbackend.AgentPhase
		if err := json.Unmarshal([]byte(`"not_a_real_phase"`), &badPhase); err == nil {
			st.Errorf("expected error unmarshaling unknown phase, got %q", badPhase)
		}
		qAct := agentbackend.RespondQuestionAction{
			RequestID:               "q-rt",
			Answers:                 map[string][]string{"q1": {"opt-a", "opt-b"}},
			AttachmentsByQuestionID: map[string][]agentbackend.Attachment{"q1": {{Name: "diff.patch", MIMEType: "text/x-diff"}}},
		}
		actRaw, err := agentbackend.MarshalAction(qAct)
		if err != nil {
			st.Fatalf("MarshalAction: %v", err)
		}
		if decAct, err := agentbackend.UnmarshalAction(injectUnknownJSONField(st, actRaw)); err != nil || !reflect.DeepEqual(decAct, qAct) {
			st.Errorf("Action roundtrip mismatch: got %#v err=%v", decAct, err)
		}
		in := int64(42)
		uRaw, _ := json.Marshal(agentbackend.UsageSnapshot{ExecutedModel: "m1", InputTokens: &in, Source: "protocol"})
		var uGot agentbackend.UsageSnapshot
		if err := json.Unmarshal(injectUnknownJSONField(st, uRaw), &uGot); err != nil || uGot.InputTokens == nil || *uGot.InputTokens != 42 || uGot.OutputTokens != nil {
			st.Errorf("UsageSnapshot roundtrip lost nil/value distinction: %#v err=%v", uGot, err)
		}
	})
	if h.Manifest != nil || entry.Descriptor.Certification == agentbackend.CertFull {
		runSub(t, "manifest_gate", func(st TestingT) {
			if h.Manifest == nil {
				st.Fatalf("backend declares Full certification without CertificationManifest")
			}
			reg := agentbackend.NewRegistry()
			if err := reg.Register(entry); err != nil {
				st.Fatalf("register for manifest check: %v", err)
			}
			if err := h.Manifest.VerifyAgainstRegistry(reg); err != nil {
				st.Errorf("manifest gate failed: %v", err)
			}
		})
	}
}

func injectUnknownJSONField(t TestingT, raw []byte) []byte {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatalf("unmarshal object for forward-compat: %v", err)
	}
	m["future_unknown_field_v99"] = map[string]any{"nested": true}
	out, err := json.Marshal(m)
	if err != nil {
		t.Fatalf("marshal forward-compat object: %v", err)
	}
	return out
}

func runLifecycleChecks(t TestingT, entry agentbackend.Entry, h Harness) {
	if h.SampleSession == nil {
		return
	}
	target := h.SampleSession()
	if err := target.Validate(); err != nil {
		t.Fatalf("sample session invalid: %v", err)
	}
	beforeG := runtime.NumGoroutine()
	runSub(t, "launch_stream_complete", func(st TestingT) {
		if entry.Executor == nil || !entry.Descriptor.HasCapability(agentbackend.CapLaunch) {
			return
		}
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		rh, err := entry.Executor.Launch(ctx, agentbackend.LaunchRequest{Session: target, Prompt: "hello"})
		if err != nil {
			st.Fatalf("Launch: %v", err)
		}
		var sawWorking, sawDelta, sawCompleted bool
		var lastSeq uint64
		for ev := range rh.Events() {
			if ev.Seq <= lastSeq {
				st.Errorf("non-monotonic event seq: %d <= %d", ev.Seq, lastSeq)
			}
			lastSeq = ev.Seq
			sawWorking = sawWorking || ((ev.Kind == agentbackend.EventStarted || ev.Kind == agentbackend.EventPhase) && ev.Phase == agentbackend.PhaseWorking)
			sawDelta = sawDelta || ev.Kind == agentbackend.EventDelta
			sawCompleted = sawCompleted || ev.Kind == agentbackend.EventCompleted
		}
		out, err := rh.Wait(ctx)
		if err != nil {
			st.Fatalf("Wait: %v", err)
		}
		if !sawWorking || !sawDelta || !sawCompleted || out.Phase != agentbackend.PhaseIdle {
			st.Errorf("lifecycle incomplete: working=%v delta=%v completed=%v phase=%q", sawWorking, sawDelta, sawCompleted, out.Phase)
		}
		if out.Usage != nil {
			if err := out.Usage.Validate(); err != nil {
				st.Errorf("invalid outcome usage: %v", err)
			}
		}
	})
	runSub(t, "controls_and_idempotency", func(st TestingT) {
		if entry.Controller == nil {
			return
		}
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		if entry.Descriptor.HasCapability(agentbackend.CapInterrupt) {
			if res, err := entry.Controller.Control(ctx, target, agentbackend.InterruptAction{Reason: "conformance"}); err != nil || !res.Accepted {
				st.Errorf("InterruptAction failed: res=%+v err=%v", res, err)
			}
		}
		if entry.Descriptor.HasCapability(agentbackend.CapRespondApproval) {
			if _, err := entry.Controller.Control(ctx, target, agentbackend.RespondApprovalAction{RequestID: "stale-nonexistent", Allow: true}); !errors.Is(err, agentbackend.ErrStaleRequest) {
				st.Errorf("stale approval want ErrStaleRequest, got %v", err)
			}
		}
		if entry.Descriptor.HasCapability(agentbackend.CapRespondQuestion) {
			if _, err := entry.Controller.Control(ctx, target, agentbackend.RespondQuestionAction{RequestID: "stale-nonexistent", Answers: map[string][]string{"q1": {"a", "b"}}}); !errors.Is(err, agentbackend.ErrStaleRequest) {
				st.Errorf("stale question want ErrStaleRequest, got %v", err)
			}
		}
		if entry.Descriptor.HasCapability(agentbackend.CapSwitchModel) {
			if res, err := entry.Controller.Control(ctx, target, agentbackend.SwitchModelAction{Model: "model-v2"}); err != nil || !res.Accepted {
				st.Errorf("SwitchModelAction failed: res=%+v err=%v", res, err)
			}
		}
		var wg sync.WaitGroup
		for range 6 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				if entry.Monitor != nil {
					if _, err := entry.Monitor.Observe(ctx, target); err != nil {
						st.Errorf("concurrent Observe: %v", err)
					}
				}
				if entry.Descriptor.HasCapability(agentbackend.CapSend) {
					if _, err := entry.Controller.Control(ctx, target, agentbackend.SendAction{Text: "ping", IdempotencyKey: "k-idem-1"}); err != nil {
						st.Errorf("concurrent idempotent Send: %v", err)
					}
				}
			}()
		}
		wg.Wait()
	})
	runSub(t, "no_goroutine_leak", func(st TestingT) {
		for deadline := time.Now().Add(300 * time.Millisecond); time.Now().Before(deadline); time.Sleep(15 * time.Millisecond) {
			runtime.GC()
			runtime.Gosched()
			if runtime.NumGoroutine() <= beforeG+2 {
				return
			}
		}
		if after := runtime.NumGoroutine(); after > beforeG+2 {
			st.Errorf("goroutine leak detected: before=%d after=%d", beforeG, after)
		}
	})
}

func runPhaseChecks(t TestingT, entry agentbackend.Entry, h Harness) {
	now := time.Date(2026, 12, 29, 4, 0, 0, 0, time.UTC)
	mk := func(src agentbackend.EvidenceSource, ph agentbackend.AgentPhase, age time.Duration, act string, disc, trunc bool) agentbackend.Observation {
		return agentbackend.Observation{
			Phase: ph, CurrentActivity: act,
			Evidence: agentbackend.Evidence{
				Source: src, ObservedAt: now.Add(-age), FreshnessTTL: 30 * time.Second,
				Confidence: 0.9, Disconnected: disc, Truncated: trunc,
			},
		}
	}
	eval := func(st TestingT, sc PhaseScenario, cands ...agentbackend.Observation) agentbackend.Observation {
		if h.ObserveScenario != nil {
			return h.ObserveScenario(st, sc, now, cands)
		}
		return agentbackend.ResolveObservation(now, cands...)
	}
	cases := []struct {
		sc   PhaseScenario
		want agentbackend.AgentPhase
		obs  []agentbackend.Observation
	}{
		{ScenarioProcessOnly, agentbackend.PhaseWorking, []agentbackend.Observation{mk(agentbackend.EvidenceProcessScreen, agentbackend.PhaseWorking, time.Second, "compiling", false, false)}},
		{ScenarioLogOnly, agentbackend.PhaseWaitingInput, []agentbackend.Observation{
			mk(agentbackend.EvidenceProcessScreen, agentbackend.PhaseIdle, time.Second, "idle", false, false),
			mk(agentbackend.EvidenceBoundLog, agentbackend.PhaseWaitingInput, time.Second, "awaiting answer", false, false),
		}},
		{ScenarioProtocolWins, agentbackend.PhaseWorking, []agentbackend.Observation{
			mk(agentbackend.EvidenceProcessScreen, agentbackend.PhaseIdle, time.Second, "idle", false, false),
			mk(agentbackend.EvidenceBoundLog, agentbackend.PhaseIdle, time.Second, "idle", false, false),
			mk(agentbackend.EvidenceProtocol, agentbackend.PhaseWorking, time.Second, "running tools", false, false),
		}},
		{ScenarioStaleHighPriority, agentbackend.PhaseUnknown, []agentbackend.Observation{
			mk(agentbackend.EvidenceProtocol, agentbackend.PhaseWorking, 5*time.Minute, "old", false, false),
			mk(agentbackend.EvidenceProcessScreen, agentbackend.PhaseIdle, time.Second, "idle", false, false),
		}},
		{ScenarioDisconnectedProtocol, agentbackend.PhaseUnknown, []agentbackend.Observation{
			mk(agentbackend.EvidenceProtocol, agentbackend.PhaseWorking, time.Second, "drop", true, false),
			mk(agentbackend.EvidenceBoundLog, agentbackend.PhaseIdle, time.Second, "idle", false, false),
		}},
		{ScenarioClockSkew, agentbackend.PhaseUnknown, []agentbackend.Observation{
			mk(agentbackend.EvidenceProtocol, agentbackend.PhaseIdle, -10*time.Minute, "future", false, false),
			mk(agentbackend.EvidenceProcessScreen, agentbackend.PhaseIdle, time.Second, "idle", false, false),
		}},
		{ScenarioLogTruncation, agentbackend.PhaseUnknown, []agentbackend.Observation{
			mk(agentbackend.EvidenceBoundLog, agentbackend.PhaseIdle, time.Second, "cut", false, true),
			mk(agentbackend.EvidenceProcessScreen, agentbackend.PhaseIdle, time.Second, "idle", false, false),
		}},
	}
	for _, tc := range cases {
		runSub(t, string(tc.sc), func(st TestingT) {
			if got := eval(st, tc.sc, tc.obs...); got.Phase != tc.want {
				st.Errorf("%s: got phase %q, want %q (reason=%q)", tc.sc, got.Phase, tc.want, got.Reason)
			}
		})
	}
	runSub(t, string(ScenarioDirtyActivity), func(st TestingT) {
		dirty := "\x1b[31mERROR\x1b[0m\x00\x07\r\n" + strings.Repeat("字", 150)
		got := eval(st, ScenarioDirtyActivity, mk(agentbackend.EvidenceProtocol, agentbackend.PhaseWorking, time.Second, dirty, false, false))
		if utf8.RuneCountInString(got.CurrentActivity) > agentbackend.MaxActivityRunes {
			st.Errorf("activity exceeds 120 runes: %d", utf8.RuneCountInString(got.CurrentActivity))
		}
		if strings.Contains(got.CurrentActivity, "\x1b") || strings.IndexFunc(got.CurrentActivity, unicode.IsControl) >= 0 {
			st.Errorf("activity retains ANSI/control chars: %q", got.CurrentActivity)
		}
	})
	runSub(t, "pid_reuse_and_compat", func(st TestingT) {
		a := agentbackend.SessionIdentity{Backend: entry.Descriptor.ID, NativeID: "s1", PID: 1234, StartTimeTicks: 100}
		b := agentbackend.SessionIdentity{Backend: entry.Descriptor.ID, NativeID: "s1", PID: 1234, StartTimeTicks: 200}
		if a.SameProcess(b) {
			st.Errorf("PID reuse with different StartTimeTicks falsely matched")
		}
		if err := (agentbackend.SessionIdentity{Backend: entry.Descriptor.ID, NativeID: "s1", PID: 1234}).Validate(); err == nil {
			st.Errorf("PID without StartTimeTicks passed Validate")
		}
		for ph, want := range map[agentbackend.AgentPhase]string{
			agentbackend.PhaseWorking: "working", agentbackend.PhaseWaitingInput: "blocked",
			agentbackend.PhaseWaitingApproval: "blocked", agentbackend.PhaseRateLimited: "blocked",
			agentbackend.PhaseError: "blocked", agentbackend.PhaseIdle: "idle", agentbackend.PhaseUnknown: "unknown",
		} {
			if got := ph.CompatLegacyStatus(); got != want {
				st.Errorf("CompatLegacyStatus(%q) = %q, want %q", ph, got, want)
			}
		}
	})
}
