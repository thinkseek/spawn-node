package proto

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
)

// ErrBodyTooLarge is returned by ParseAgentEventsPush when the payload exceeds MaxAgentEventsBody.
var ErrBodyTooLarge = errors.New("body exceeds limit")

// AgentEventObservedKind is the EventKind tag required for POST /node/v1/agent-events entries.
const AgentEventObservedKind = "agent.observed"

// AgentObservedDetail matches Rust `EventKind::AgentObserved` serialization fields.
type AgentObservedDetail struct {
	TerminalAddress  string          `json:"terminal_address"`
	ManagedSessionID *string         `json:"managed_session_id,omitempty"`
	Engine           *string         `json:"engine,omitempty"`
	NativeSessionID  *string         `json:"native_session_id,omitempty"`
	Fidelity         string          `json:"fidelity"`
	Origins          []string        `json:"origins,omitempty"`
	EventKind        string          `json:"event_kind"`
	Summary          *string         `json:"summary,omitempty"`
	ObservedAtMs     *int64          `json:"observed_at_ms,omitempty"`
	Metadata         json.RawMessage `json:"metadata,omitempty"`
}

// AgentObservedKind wraps the tagged Rust `EventKind::AgentObserved` object.
type AgentObservedKind struct {
	Name   string              `json:"name"`
	Detail AgentObservedDetail `json:"detail"`
}

// AgentEventEntry is one deduplicated `agent.observed` entry in a node ingest batch.
type AgentEventEntry struct {
	SourceEventID string            `json:"source_event_id"`
	Kind          AgentObservedKind `json:"kind"`
}

// AgentEventsPush is the request body of POST /node/v1/agent-events.
type AgentEventsPush struct {
	V         int               `json:"v"`
	CellID    string            `json:"cell_id"`
	Terminal  string            `json:"terminal"`
	Fidelity  string            `json:"fidelity,omitempty"`
	LatestKey string            `json:"latest_key,omitempty"`
	Events    []AgentEventEntry `json:"events"`
}

// AgentEventsAnswer is the signed response body of POST /node/v1/agent-events.
type AgentEventsAnswer struct {
	V               int    `json:"v"`
	ServerTimeMs    uint64 `json:"server_time_ms"`
	TerminalAddress string `json:"terminal_address"`
	Received        uint64 `json:"received"`
	Inserted        uint64 `json:"inserted"`
	Deduplicated    uint64 `json:"deduplicated"`
	LatestEventID   *int64 `json:"latest_event_id,omitempty"`
}

// AgentGrantInputs is the typed `Grant.Inputs` payload for `JobKindAgent`.
// Experimental Wave 2 (AR-5B) node-side forward contract.
type AgentGrantInputs struct {
	Engine                string `json:"engine"`
	Terminal              string `json:"terminal,omitempty"`
	WorkspaceRef          string `json:"workspace_ref,omitempty"`
	SnapshotDigest        string `json:"snapshot_digest,omitempty"`
	WorkingDir            string `json:"working_dir,omitempty"`
	PromptMode            string `json:"prompt_mode,omitempty"`
	InitialPrompt         string `json:"initial_prompt,omitempty"`
	ResumeNativeSessionID string `json:"resume_native_session_id,omitempty"`
	Model                 string `json:"model,omitempty"`
	TurnTimeoutS          int64  `json:"turn_timeout_s,omitempty"`
	HerdrSession          string `json:"herdr_session,omitempty"`
}

var engineRE = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,31}$`)

// ValidEngine reports whether name is a valid agent engine identifier.
func ValidEngine(name string) bool { return engineRE.MatchString(name) }

// Validate checks protocol version, local terminal grammar, batch cap, keys, and event kinds.
func (p AgentEventsPush) Validate() error {
	if p.V != 1 {
		return errors.New("agent_events: v must be 1")
	}
	if p.CellID == "" {
		return errors.New("agent_events: empty cell_id")
	}
	if !ValidNodeLocalTerminal(p.Terminal) {
		return errors.New("agent_events: invalid local terminal")
	}
	if p.Fidelity != "" && !ValidFidelity(p.Fidelity) {
		return fmt.Errorf("agent_events: invalid fidelity %q", p.Fidelity)
	}
	if p.LatestKey != "" && !ValidEventKey(p.LatestKey) {
		return errors.New("agent_events: invalid latest_key")
	}
	if len(p.Events) > MaxAgentEventsBatch {
		return fmt.Errorf("agent_events: events length %d exceeds %d", len(p.Events), MaxAgentEventsBatch)
	}
	for i, e := range p.Events {
		if !ValidEventKey(e.SourceEventID) {
			return fmt.Errorf("agent_events: events[%d].source_event_id invalid", i)
		}
		if e.Kind.Name != AgentEventObservedKind {
			return fmt.Errorf("agent_events: events[%d].kind.name must be %q", i, AgentEventObservedKind)
		}
		d := e.Kind.Detail
		if d.TerminalAddress == "" {
			return fmt.Errorf("agent_events: events[%d].kind.detail.terminal_address required", i)
		}
		if !ValidFidelity(d.Fidelity) {
			return fmt.Errorf("agent_events: events[%d].kind.detail.fidelity %q invalid", i, d.Fidelity)
		}
		if d.EventKind == "" {
			return fmt.Errorf("agent_events: events[%d].kind.detail.event_kind required", i)
		}
		if len(bytes.TrimSpace(d.Metadata)) > 0 {
			if err := ValidateJSON(d.Metadata); err != nil {
				return fmt.Errorf("agent_events: events[%d].kind.detail.metadata: %w", i, err)
			}
		}
	}
	return nil
}

// Marshal validates and encodes AgentEventsPush compactly without HTML escaping.
func (p AgentEventsPush) Marshal() ([]byte, error) {
	if p.V == 0 {
		p.V = 1
	}
	if p.Events == nil {
		p.Events = []AgentEventEntry{}
	} else {
		events := make([]AgentEventEntry, len(p.Events))
		copy(events, p.Events)
		for i := range events {
			if len(bytes.TrimSpace(events[i].Kind.Detail.Metadata)) == 0 {
				events[i].Kind.Detail.Metadata = json.RawMessage("{}")
			}
		}
		p.Events = events
	}
	if err := p.Validate(); err != nil {
		return nil, err
	}
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(p); err != nil {
		return nil, err
	}
	out := bytes.TrimSuffix(b.Bytes(), []byte("\n"))
	if len(out) > MaxAgentEventsBody {
		return nil, fmt.Errorf("%w: agent_events body %d exceeds %d", ErrBodyTooLarge, len(out), MaxAgentEventsBody)
	}
	if err := ValidateJSON(out); err != nil {
		return nil, err
	}
	return out, nil
}

// ParseAgentEventsPush parses and validates a POST /node/v1/agent-events request body.
func ParseAgentEventsPush(body []byte) (AgentEventsPush, error) {
	var p AgentEventsPush
	if len(body) > MaxAgentEventsBody {
		return p, fmt.Errorf("%w: agent_events body %d exceeds %d", ErrBodyTooLarge, len(body), MaxAgentEventsBody)
	}
	if err := ValidateJSON(body); err != nil {
		return p, err
	}
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&p); err != nil {
		return AgentEventsPush{}, fmt.Errorf("agent_events: %w", err)
	}
	if err := p.Validate(); err != nil {
		return AgentEventsPush{}, err
	}
	return p, nil
}

// ParseAgentGrantInputs decodes and validates typed `Grant.Inputs` for `JobKindAgent`.
func ParseAgentGrantInputs(raw json.RawMessage) (AgentGrantInputs, error) {
	var in AgentGrantInputs
	if len(bytes.TrimSpace(raw)) == 0 {
		return in, errors.New("agent inputs: empty")
	}
	if err := ValidateJSON(raw); err != nil {
		return in, fmt.Errorf("agent inputs: %w", err)
	}
	if err := json.Unmarshal(raw, &in); err != nil {
		return in, fmt.Errorf("agent inputs: %w", err)
	}
	if !ValidEngine(in.Engine) {
		return AgentGrantInputs{}, fmt.Errorf("agent inputs: invalid engine %q", in.Engine)
	}
	if in.Terminal != "" && !ValidNodeLocalTerminal(in.Terminal) {
		return AgentGrantInputs{}, fmt.Errorf("agent inputs: invalid terminal %q", in.Terminal)
	}
	if in.TurnTimeoutS < 0 {
		return AgentGrantInputs{}, errors.New("agent inputs: negative turn_timeout_s")
	}
	switch in.PromptMode {
	case "", "interactive", "oneshot", "resume":
	default:
		return AgentGrantInputs{}, fmt.Errorf("agent inputs: invalid prompt_mode %q", in.PromptMode)
	}
	return in, nil
}
