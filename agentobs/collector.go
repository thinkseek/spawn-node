package agentobs

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/thinkseek/spawn-node/proto"
)

// HerdrTerminalInfo summarizes live terminal state from `spawn-hc` (`terminal.get`).
type HerdrTerminalInfo struct {
	Address string
	Alive   bool
	Exit    *int
	Signal  *int   // the signal that ended it (spawn-hc "signal"), nil when none
	State   string // spawn-hc "state" ("running", "finished", ...), "" when absent
	Reason  string // why it finished (spawn-hc "reason": "holder_lost", ...), "" when absent
	PID     int
	Title   string
}

// HerdrReader queries live terminal state and text snapshots from `spawn-hc`.
type HerdrReader interface {
	GetTerminal(ctx context.Context, address string) (HerdrTerminalInfo, error)
	ReadTerminal(ctx context.Context, address string, tailLines int) (string, error)
}

// ObservationInput describes a locally fused agent event before redaction.
type ObservationInput struct {
	BootID          string
	Terminal        string
	Engine          string
	NativeSessionID string
	Fidelity        string
	Origins         []string
	EventKind       string
	Summary         string
	ObservedAtMs    int64
	Metadata        json.RawMessage
	Seq             uint64
}

// MakeSourceEventID produces a retry-safe deterministic key (`<= 256` bytes,
// printable ASCII) scoped by boot, local terminal, origin, sequence, and payload hash.
func MakeSourceEventID(bootID, terminal, origin string, seq uint64, payload []byte) string {
	boot8 := bootID
	if len(boot8) > 8 {
		boot8 = boot8[:8]
	}
	if boot8 == "" {
		boot8 = "00000000"
	}
	cleanOrigin := strings.Map(func(r rune) rune {
		if (r >= 'A' && r <= 'Z') || (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-' || r == '_' {
			return r
		}
		return '_'
	}, origin)
	if cleanOrigin == "" {
		cleanOrigin = "obs"
	}
	sum := proto.SHA256Hex(payload)[:12]
	id := fmt.Sprintf("n:%s:%s:%s:%d:%s", boot8, terminal, cleanOrigin, seq, sum)
	if len(id) > proto.MaxEventKeyBytes {
		return id[:proto.MaxEventKeyBytes]
	}
	return id
}

// DigestScreen returns a short stable digest for screen-diff change detection.
func DigestScreen(screen string) string {
	return proto.SHA256Hex([]byte(screen))[:16]
}

// BuildObservedEvent validates node-local terminal naming, wraps an
// `agent.observed` entry, and applies egress redaction.
func BuildObservedEvent(in ObservationInput) (proto.AgentEventEntry, error) {
	if !proto.ValidNodeLocalTerminal(in.Terminal) {
		return proto.AgentEventEntry{}, fmt.Errorf("agentobs: invalid node-local terminal %q", in.Terminal)
	}
	if !proto.ValidFidelity(in.Fidelity) {
		return proto.AgentEventEntry{}, fmt.Errorf("agentobs: invalid fidelity %q", in.Fidelity)
	}
	if in.EventKind == "" {
		return proto.AgentEventEntry{}, errors.New("agentobs: empty event_kind")
	}

	var enginePtr *string
	if in.Engine != "" {
		e := in.Engine
		enginePtr = &e
	}
	var nativePtr *string
	if in.NativeSessionID != "" {
		ns := in.NativeSessionID
		nativePtr = &ns
	}
	var summaryPtr *string
	if in.Summary != "" {
		s := in.Summary
		summaryPtr = &s
	}
	var tsPtr *int64
	if in.ObservedAtMs > 0 {
		t := in.ObservedAtMs
		tsPtr = &t
	}
	originTag := "pty"
	if len(in.Origins) > 0 {
		originTag = in.Origins[0]
	}

	meta := in.Metadata
	if len(bytes.TrimSpace(meta)) == 0 {
		meta = json.RawMessage(`{}`)
	}

	entry := proto.AgentEventEntry{
		SourceEventID: MakeSourceEventID(in.BootID, in.Terminal, originTag, in.Seq, []byte(in.EventKind+"|"+in.Summary+"|"+string(meta))),
		Kind: proto.AgentObservedKind{
			Name: proto.AgentEventObservedKind,
			Detail: proto.AgentObservedDetail{
				TerminalAddress:  in.Terminal, // always node-local; gateway stamps <node_name>/<terminal>
				ManagedSessionID: nil,
				Engine:           enginePtr,
				NativeSessionID:  nativePtr,
				Fidelity:         in.Fidelity,
				Origins:          append([]string(nil), in.Origins...),
				EventKind:        in.EventKind,
				Summary:          summaryPtr,
				ObservedAtMs:     tsPtr,
				Metadata:         meta,
			},
		},
	}
	RedactEvent(&entry)
	return entry, nil
}
