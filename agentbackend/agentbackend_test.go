package agentbackend_test

import (
	"context"
	"encoding/json"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/thinkseek/spawn-node/agentbackend"
)

type stubBackend struct{}

func (stubBackend) Launch(context.Context, agentbackend.LaunchRequest) (agentbackend.RunHandle, error) {
	return nil, nil
}
func (stubBackend) Discover(context.Context) ([]agentbackend.SessionRecord, error) { return nil, nil }
func (stubBackend) Observe(context.Context, agentbackend.SessionIdentity) (agentbackend.Observation, error) {
	return agentbackend.Observation{}, nil
}
func (stubBackend) Control(context.Context, agentbackend.SessionIdentity, agentbackend.Action) (agentbackend.ActionResult, error) {
	return agentbackend.ActionResult{}, nil
}
func (stubBackend) ReadUsage(context.Context, agentbackend.SessionIdentity) (agentbackend.UsageSnapshot, error) {
	return agentbackend.UsageSnapshot{}, nil
}
func (stubBackend) ArchiveRaw(context.Context, agentbackend.SessionIdentity, agentbackend.ArchiveRequest) (agentbackend.ArchiveReceipt, error) {
	return agentbackend.ArchiveReceipt{}, nil
}

func sampleDescriptor(id agentbackend.BackendID, aliases ...string) agentbackend.Descriptor {
	return agentbackend.Descriptor{
		ID: id, DisplayName: "Test Agent", Aliases: aliases,
		Tier: agentbackend.Tier1Full, Certification: agentbackend.CertFull, Capabilities: agentbackend.AllCapabilities(),
		Exec:    agentbackend.ExecSpec{Kind: agentbackend.ExecStructuredPipe, SpawnSandbox: true},
		Probe:   agentbackend.ProbeSpec{Sources: []agentbackend.ProbeSource{agentbackend.ProbeProtocolDaemon, agentbackend.ProbeJSONLTail, agentbackend.ProbeProcessAndScreen}, FreshnessTTL: 30 * time.Second},
		Control: agentbackend.ControlSpec{Mode: agentbackend.ControlProtocol},
		Archive: agentbackend.ArchiveSpec{Enabled: true, Format: "srw1", MaxBytes: 1 << 20, RedactSecrets: true},
		Usage:   agentbackend.UsageSpec{Enabled: true, Source: "protocol"},
	}
}

func TestAgentPhaseAndResolveObservation(t *testing.T) {
	for ph, want := range map[agentbackend.AgentPhase]string{
		agentbackend.PhaseWorking: "working", agentbackend.PhaseWaitingInput: "blocked",
		agentbackend.PhaseWaitingApproval: "blocked", agentbackend.PhaseRateLimited: "blocked",
		agentbackend.PhaseError: "blocked", agentbackend.PhaseIdle: "idle", agentbackend.PhaseUnknown: "unknown",
	} {
		b, err := json.Marshal(ph)
		var dec agentbackend.AgentPhase
		if err != nil || json.Unmarshal(b, &dec) != nil || dec != ph || ph.CompatLegacyStatus() != want {
			t.Fatalf("phase %q roundtrip=%q err=%v legacy=%q want=%q", ph, dec, err, ph.CompatLegacyStatus(), want)
		}
	}
	var bad agentbackend.AgentPhase
	if err := json.Unmarshal([]byte(`"bogus"`), &bad); err == nil {
		t.Fatal("expected unknown phase unmarshal error")
	}

	now := time.Date(2026, 12, 29, 5, 0, 0, 0, time.UTC)
	mk := func(src agentbackend.EvidenceSource, ph agentbackend.AgentPhase, age time.Duration, act string, disc, trunc bool) agentbackend.Observation {
		return agentbackend.Observation{
			Phase: ph, CurrentActivity: act,
			Evidence: agentbackend.Evidence{Source: src, ObservedAt: now.Add(-age), FreshnessTTL: 30 * time.Second, Confidence: 0.9, Disconnected: disc, Truncated: trunc},
		}
	}
	if got := agentbackend.ResolveObservation(now,
		mk(agentbackend.EvidenceProcessScreen, agentbackend.PhaseIdle, time.Second, "idle", false, false),
		mk(agentbackend.EvidenceBoundLog, agentbackend.PhaseIdle, time.Second, "idle", false, false),
		mk(agentbackend.EvidenceProtocol, agentbackend.PhaseWorking, time.Second, "\x1b[31mhi\x1b[0m\x00"+strings.Repeat("字", 140), false, false),
	); got.Phase != agentbackend.PhaseWorking || utf8.RuneCountInString(got.CurrentActivity) > agentbackend.MaxActivityRunes || strings.IndexFunc(got.CurrentActivity, unicode.IsControl) >= 0 {
		t.Fatalf("protocol precedence/sanitization failed: %+v", got)
	}
	for name, cands := range map[string][]agentbackend.Observation{
		"stale":        {mk(agentbackend.EvidenceProtocol, agentbackend.PhaseWorking, 2*time.Minute, "", false, false), mk(agentbackend.EvidenceProcessScreen, agentbackend.PhaseIdle, time.Second, "", false, false)},
		"disconnected": {mk(agentbackend.EvidenceProtocol, agentbackend.PhaseWorking, time.Second, "", true, false), mk(agentbackend.EvidenceBoundLog, agentbackend.PhaseIdle, time.Second, "", false, false)},
		"clock_skew":   {mk(agentbackend.EvidenceProtocol, agentbackend.PhaseIdle, -2*time.Minute, "", false, false), mk(agentbackend.EvidenceProcessScreen, agentbackend.PhaseIdle, time.Second, "", false, false)},
		"truncated":    {mk(agentbackend.EvidenceBoundLog, agentbackend.PhaseIdle, time.Second, "", false, true), mk(agentbackend.EvidenceProcessScreen, agentbackend.PhaseIdle, time.Second, "", false, false)},
	} {
		if got := agentbackend.ResolveObservation(now, cands...); got.Phase != agentbackend.PhaseUnknown {
			t.Errorf("%s: got %q, want unknown", name, got.Phase)
		}
	}
}

func TestDescriptorRegistryActionsAndManifest(t *testing.T) {
	base := sampleDescriptor("ref-agent", "refcli")
	if err := base.Validate(); err != nil {
		t.Fatalf("valid descriptor failed: %v", err)
	}
	mutate := func(fn func(*agentbackend.Descriptor)) agentbackend.Descriptor {
		d := base
		d.Capabilities, d.Aliases, d.Probe.Sources = slices.Clone(base.Capabilities), slices.Clone(base.Aliases), slices.Clone(base.Probe.Sources)
		fn(&d)
		return d
	}
	for i, bad := range []agentbackend.Descriptor{
		mutate(func(d *agentbackend.Descriptor) { d.Tier = agentbackend.Tier2Monitored }),
		mutate(func(d *agentbackend.Descriptor) { d.Exec.Kind = agentbackend.ExecNone }),
		mutate(func(d *agentbackend.Descriptor) {
			d.Probe.Sources = []agentbackend.ProbeSource{agentbackend.ProbeProcessAndScreen, agentbackend.ProbeProtocolDaemon}
		}),
		mutate(func(d *agentbackend.Descriptor) { d.Archive.Format = "" }),
		mutate(func(d *agentbackend.Descriptor) { d.Usage.Source = "" }),
	} {
		if err := bad.Validate(); err == nil {
			t.Errorf("invalid descriptor case %d passed Validate", i)
		}
	}

	s := stubBackend{}
	entry := agentbackend.Entry{Descriptor: base, Executor: s, Monitor: s, Controller: s, Archivist: s}
	reg := agentbackend.NewRegistry()
	if err := reg.Register(entry); err != nil {
		t.Fatalf("Register: %v", err)
	}
	if err := reg.Register(agentbackend.Entry{Descriptor: sampleDescriptor("other", "refcli"), Executor: s, Monitor: s, Controller: s, Archivist: s}); err == nil {
		t.Error("expected alias collision error")
	}
	if got, ok := reg.MatchText("/usr/bin/refcli --help"); !ok || got.Descriptor.ID != "ref-agent" {
		t.Fatalf("MatchText word-boundary failed: ok=%v", ok)
	}
	if _, ok := reg.MatchText("myrefcli-tool"); ok {
		t.Error("MatchText violated ASCII word boundary")
	}
	var wg sync.WaitGroup
	for range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, _ = reg.MatchExact("RefCLI")
			_ = reg.List()
		}()
	}
	wg.Wait()

	qAct := agentbackend.RespondQuestionAction{
		RequestID: "q-1", Answers: map[string][]string{"k": {"a", "b"}},
		AttachmentsByQuestionID: map[string][]agentbackend.Attachment{"k": {{Name: "a.txt", MIMEType: "text/plain"}}},
	}
	rawAct, err := agentbackend.MarshalAction(qAct)
	if err != nil {
		t.Fatalf("MarshalAction: %v", err)
	}
	if dec, err := agentbackend.UnmarshalAction(rawAct); err != nil || !reflect.DeepEqual(dec, qAct) {
		t.Fatalf("UnmarshalAction mismatch: got=%#v err=%v", dec, err)
	}
	if err := (agentbackend.SessionIdentity{Backend: "ref-agent", NativeID: "s1", PID: 99}).Validate(); err == nil {
		t.Error("PID without StartTimeTicks should fail")
	}
	if (agentbackend.SessionIdentity{Backend: "ref-agent", NativeID: "s1", PID: 99, StartTimeTicks: 1}).SameProcess(
		agentbackend.SessionIdentity{Backend: "ref-agent", NativeID: "s1", PID: 99, StartTimeTicks: 2},
	) {
		t.Error("different StartTimeTicks must not match SameProcess")
	}
	if err := (agentbackend.UsageSnapshot{}).Validate(); err == nil {
		t.Error("empty UsageSnapshot without UnavailableReason should fail")
	}

	faults := make(map[agentbackend.FaultKind]bool, len(agentbackend.RequiredFaultKinds()))
	for _, f := range agentbackend.RequiredFaultKinds() {
		faults[f] = true
	}
	now := time.Now().UTC()
	m := agentbackend.CertificationManifest{
		Version: 1, GeneratedAt: now,
		Backends: []agentbackend.BackendCertification{{
			Backend: "ref-agent", Certification: agentbackend.CertFull,
			Pillars:      agentbackend.PillarChecks{Executor: true, Monitor: true, Controller: true, Archivist: true},
			FaultsPassed: faults, SmokePassed: true, VerifiedAt: now,
		}},
	}
	if err := m.VerifyAgainstRegistry(reg); err != nil {
		t.Fatalf("valid manifest failed: %v", err)
	}
	m.Backends[0].FaultsPassed[agentbackend.FaultCrashMidTurn] = false
	if err := m.VerifyAgainstRegistry(reg); err == nil {
		t.Error("manifest missing fault pass should fail")
	}
}
