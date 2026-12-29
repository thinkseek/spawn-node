package proto_test

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/thinkseek/spawn-node/proto"
)

func strPtr(s string) *string { return &s }
func i64Ptr(v int64) *int64   { return &v }

func sampleAgentPush() proto.AgentEventsPush {
	return proto.AgentEventsPush{
		V:         1,
		CellID:    "c0",
		Terminal:  "t7",
		Fidelity:  "session_enriched",
		LatestKey: "k-obs-1",
		Events: []proto.AgentEventEntry{
			{
				SourceEventID: "node:t7:k-obs-1",
				Kind: proto.AgentObservedKind{
					Name: proto.AgentEventObservedKind,
					Detail: proto.AgentObservedDetail{
						TerminalAddress: "t7",
						Engine:          strPtr("claude"),
						NativeSessionID: strPtr("nat-1"),
						Fidelity:        "session_enriched",
						Origins:         []string{"herdr_pty", "native_session"},
						EventKind:       "tool_started",
						Summary:         strPtr("ok"),
						ObservedAtMs:    i64Ptr(1700000000000),
						Metadata:        json.RawMessage(`{"tool":"Read"}`),
					},
				},
			},
		},
	}
}

func TestValidNodeLocalTerminal(t *testing.T) {
	valid := []string{
		"t1",
		"t7",
		"a-job01",
		"A0.b_c-1",
		strings.Repeat("a", proto.MaxNodeLocalTerminalBytes),
	}
	for _, term := range valid {
		if !proto.ValidNodeLocalTerminal(term) {
			t.Errorf("expected valid terminal %q", term)
		}
	}

	invalid := []string{
		"",
		".",
		"..",
		"-t1",
		".t1",
		"_t1",
		"n252/t7",
		"../t7",
		"t1/sub",
		`t1\sub`,
		"bad term",
		"t1?x=1",
		"t1#frag",
		"t1%20",
		"t1\n",
		"\u00a0t1",
		"t1\u2028x",
		"t1\u202ex",
		"t1é",
		strings.Repeat("a", proto.MaxNodeLocalTerminalBytes+1),
	}
	for _, term := range invalid {
		if proto.ValidNodeLocalTerminal(term) {
			t.Errorf("expected invalid terminal %q", term)
		}
	}
}

func TestAgentEventsCapAndRoundTrip(t *testing.T) {
	capBytes, ok := proto.CapFor("POST", proto.AgentEventsPath)
	if !ok || capBytes != proto.MaxAgentEventsBody {
		t.Fatalf("CapFor(%s) = (%d, %v), want (%d, true)", proto.AgentEventsPath, capBytes, ok, proto.MaxAgentEventsBody)
	}

	push := sampleAgentPush()
	raw, err := push.Marshal()
	if err != nil {
		t.Fatalf("Marshal: %v", err)
	}
	parsed, err := proto.ParseAgentEventsPush(raw)
	if err != nil {
		t.Fatalf("ParseAgentEventsPush: %v", err)
	}
	if parsed.Terminal != "t7" || len(parsed.Events) != 1 || parsed.Events[0].Kind.Name != "agent.observed" {
		t.Fatalf("unexpected parsed push: %+v", parsed)
	}
}

func TestAgentEventsRejectsInvalidPayloadsAndOversize(t *testing.T) {
	push := sampleAgentPush()

	for _, badTerm := range []string{"n252/t7", "../t7", ".", "..", "-t1", ".t1", "_t1", "", "bad term", "\u00a0t1", "t1\u2028x", "t1\u202ex", strings.Repeat("a", 129)} {
		bad := push
		bad.Terminal = badTerm
		b, err := json.Marshal(bad)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := proto.ParseAgentEventsPush(b); err == nil {
			t.Errorf("expected terminal %q to fail", badTerm)
		}
	}

	// Non-agent.observed kind refused.
	badKind := push
	badKind.Events = append([]proto.AgentEventEntry(nil), push.Events...)
	badKind.Events[0].Kind.Name = "message.received"
	b, _ := json.Marshal(badKind)
	if _, err := proto.ParseAgentEventsPush(b); err == nil {
		t.Error("expected non-agent.observed kind to be rejected")
	}

	// Invalid fidelity refused.
	badFidelity := push
	badFidelity.Fidelity = "raw_pty"
	b, _ = json.Marshal(badFidelity)
	if _, err := proto.ParseAgentEventsPush(b); err == nil {
		t.Error("expected invalid fidelity to be rejected")
	}

	// Batch > 200 refused (200 ok).
	batch200 := push
	batch200.Events = make([]proto.AgentEventEntry, proto.MaxAgentEventsBatch)
	for i := range batch200.Events {
		e := push.Events[0]
		e.SourceEventID = "k"
		batch200.Events[i] = e
	}
	if _, err := batch200.Marshal(); err != nil {
		t.Fatalf("200-entry batch failed: %v", err)
	}
	batch201 := batch200
	batch201.Events = append(batch201.Events, push.Events[0])
	b201, _ := json.Marshal(batch201)
	if _, err := proto.ParseAgentEventsPush(b201); err == nil {
		t.Error("expected 201-entry batch to be rejected")
	}

	// Oversize (> 256 KiB) returns ErrBodyTooLarge.
	over := bytes.Repeat([]byte(" "), proto.MaxAgentEventsBody+1)
	_, err := proto.ParseAgentEventsPush(over)
	if !errors.Is(err, proto.ErrBodyTooLarge) {
		t.Errorf("oversize err = %v, want ErrBodyTooLarge", err)
	}
}

func TestVerifyGrantAgentKindAndEnv(t *testing.T) {
	primPub, primPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	nodePub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	nodeID := proto.KeyID(nodePub)
	nowMs := uint64(time.Now().UnixMilli())

	signGrant := func(g proto.Grant) proto.SignedGrant {
		raw, err := json.Marshal(g)
		if err != nil {
			t.Fatal(err)
		}
		sig := ed25519.Sign(primPriv, proto.GrantSigningInput(raw))
		return proto.SignedGrant{
			Grant: proto.B64U(raw),
			Sig:   proto.B64U(sig),
		}
	}

	validGrant := proto.Grant{
		V:          1,
		JobID:      "agent-01234567",
		LeaseEpoch: 1,
		NodeID:     nodeID,
		Kind:       proto.JobKindAgent,
		ExpiresMs:  nowMs + 30000,
		Attempt:    1,
		Cost:       map[string]int64{"agent_claude": 1},
		TimeoutS:   1800,
		Inputs:     json.RawMessage(`{"engine":"claude","terminal":"a-agent01","prompt_mode":"oneshot","initial_prompt":"hi","turn_timeout_s":1800}`),
		Env:        map[string]string{"LANG": "C.UTF-8", "SPAWN_AGENT_MODEL": "sonnet"},
	}
	parsed, _, err := proto.VerifyGrant(primPub, signGrant(validGrant), nodeID, nowMs)
	if err != nil {
		t.Fatalf("VerifyGrant(agent): %v", err)
	}
	if parsed.Kind != proto.JobKindAgent {
		t.Fatalf("Kind = %q, want %q", parsed.Kind, proto.JobKindAgent)
	}

	// Reject DATABASE_URL env in agent grant.
	dbGrant := validGrant
	dbGrant.Env = map[string]string{"SPAWN_DATABASE_URL": "postgres://secret"}
	if _, _, err := proto.VerifyGrant(primPub, signGrant(dbGrant), nodeID, nowMs); err == nil {
		t.Error("expected DATABASE_URL env in agent grant to fail")
	}

	// Reject malformed inputs (federated terminal in agent inputs).
	badInputs := validGrant
	badInputs.Inputs = json.RawMessage(`{"engine":"claude","terminal":"n252/a1"}`)
	if _, _, err := proto.VerifyGrant(primPub, signGrant(badInputs), nodeID, nowMs); err == nil {
		t.Error("expected federated terminal in agent inputs to fail")
	}
}

func TestHeartbeatLeasePhaseClosedWireEnum(t *testing.T) {
	el := int64(5)
	for _, valid := range []proto.LeasePhase{proto.PhaseFetching, proto.PhaseRunning, proto.PhaseCollecting} {
		if !proto.ValidLeasePhase(valid) {
			t.Fatalf("ValidLeasePhase(%q) = false, want true", valid)
		}
		hb := proto.Heartbeat{
			V:          1,
			CellID:     "c0",
			State:      "active",
			SpecSHA256: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
			Leases: []proto.BeatLease{{
				JobID:      "agent-01234567",
				LeaseEpoch: 1,
				Phase:      valid,
				ElapsedS:   &el,
			}},
			Edge: proto.EdgeTimer,
		}
		if _, err := hb.Marshal(); err != nil {
			t.Fatalf("Heartbeat.Marshal with valid phase %q failed: %v", valid, err)
		}
	}

	for _, invalid := range []proto.LeasePhase{"starting", "running_turn", "draining", "flushing_events"} {
		if proto.ValidLeasePhase(invalid) {
			t.Fatalf("ValidLeasePhase(%q) = true, want false", invalid)
		}
		hb := proto.Heartbeat{
			V:          1,
			CellID:     "c0",
			State:      "active",
			SpecSHA256: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
			Leases: []proto.BeatLease{{
				JobID:      "agent-01234567",
				LeaseEpoch: 1,
				Phase:      invalid,
				ElapsedS:   &el,
			}},
			Edge: proto.EdgeTimer,
		}
		if _, err := hb.Marshal(); err == nil {
			t.Fatalf("Heartbeat.Marshal accepted non-wire phase %q", invalid)
		}
	}
}

// Audit 146 P1-2: detail.event_kind must follow the strict SSE event token
// grammar [A-Za-z0-9._:-]{1,64}; CR/LF/NUL/whitespace/control chars could
// otherwise inject arbitrary SSE framing lines downstream.
func TestAgentEventsRejectsSSEInjectionEventKind(t *testing.T) {
	push := sampleAgentPush()
	for _, badKind := range []string{
		"",
		"ok\r\nevent: injected",
		"ok\nevent: injected",
		"ok\r",
		"ok\x00",
		"has space",
		"tab\there",
		strings.Repeat("a", 65),
		"slash/notallowed",
	} {
		bad := push
		bad.Events = append([]proto.AgentEventEntry(nil), push.Events...)
		bad.Events[0].Kind.Detail.EventKind = badKind
		b, err := json.Marshal(bad)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := proto.ParseAgentEventsPush(b); err == nil {
			t.Errorf("event_kind %q accepted, want rejected", badKind)
		}
	}
	for _, goodKind := range []string{"tool_started", "a.b:c-d", "A0", "agent.observed"} {
		ok := push
		ok.Events = append([]proto.AgentEventEntry(nil), push.Events...)
		ok.Events[0].Kind.Detail.EventKind = goodKind
		if _, err := ok.Marshal(); err != nil {
			t.Errorf("event_kind %q rejected: %v", goodKind, err)
		}
	}
}
