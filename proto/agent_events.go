package proto

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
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
	// ExecutionID is the execution the terminal resolved to (exec_<job>);
	// UsageInserted/UsageDropped say how the request's cost entries were
	// booked, so a node can tell dropped usage from delivered usage.
	ExecutionID   string `json:"execution_id,omitempty"`
	UsageInserted uint64 `json:"usage_inserted,omitempty"`
	UsageDropped  uint64 `json:"usage_dropped,omitempty"`
}

func StructuredDriverKind(engine string) string {
	return map[string]string{"claude": "claude_stream", "codex": "codex_appserver", "agy": "acp"}[engine]
}

// AgentGrantInputs is the typed `Grant.Inputs` payload for `JobKindAgent`.
// Experimental Wave 2 (AR-5B) node-side forward contract.
type AgentGrantInputs struct {
	StructuredDriver bool   `json:"structured_driver,omitempty"`
	DriverKind       string `json:"driver_kind,omitempty"`
	SessionID        string `json:"session_id,omitempty"`
	Engine           string `json:"engine"`
	Terminal         string `json:"terminal,omitempty"`
	// Workspace is the runtime-2 workspace (D3): the node clones Base
	// from its mirror of Repo into the job's own tier. Nil: the engine
	// runs in WorkingDir under agent_work_root (attended, the operator's
	// own checkout).
	Workspace             *AgentWorkspace `json:"workspace,omitempty"`
	WorkingDir            string          `json:"working_dir,omitempty"`
	PromptMode            string          `json:"prompt_mode,omitempty"`
	InitialPrompt         string          `json:"initial_prompt,omitempty"`
	ResumeNativeSessionID string          `json:"resume_native_session_id,omitempty"`
	Model                 string          `json:"model,omitempty"`
	ExecutionProfile      string          `json:"execution_profile,omitempty"`
	TurnTimeoutS          int64           `json:"turn_timeout_s,omitempty"`
	HerdrSession          string          `json:"herdr_session,omitempty"`
	// ContextDigest names the grant's context pack ("sha256:<64 hex>"):
	// the one ArtifactRoleContextPack artifact, of this digest, that the
	// node unpacks under the workspace's .spawn/context before the engine
	// starts (Grant.ContextPack). Empty: no context pack.
	ContextDigest string `json:"context_digest,omitempty"`
	// SnapshotDigest names a crash-safe workspace checkpoint tree
	// (spawn-tree-v1 "sha256:<64 hex>", spawn-node#32 / control-plane
	// recovery spawn#392-393). When present the node pulls and materializes
	// the snapshot into the job workspace via cassync before starting the
	// engine, so a same-host restart or cross-host failover resumes from the
	// checkpoint rather than an empty checkout. Empty: no snapshot.
	SnapshotDigest string `json:"snapshot_digest,omitempty"`
	// NativeResume enables orthogonal unattended native-session capture/restore
	// under an isolated per-job HOME (independent of attended PromptMode
	// "resume" and legacy ResumeNativeSessionID).
	NativeResume *NativeResumeSpec `json:"native_resume,omitempty"`
}

// NativeResumeSpec is signed with Grant.Inputs for unattended native sessions.
// Scope alone starts a fresh session and requests candidate capture on clean
// exit; SessionID + ContentSHA256 restores a control-plane-confirmed transcript
// from the node's local verified cache (failing closed on any mismatch).
type NativeResumeSpec struct {
	Scope            string `json:"scope"`
	SessionID        string `json:"session_id,omitempty"`
	ContentSHA256    string `json:"content_sha256,omitempty"`
	SourceJobID      string `json:"source_job_id,omitempty"`
	SourceLeaseEpoch uint64 `json:"source_lease_epoch,omitempty"`
}

// AgentWorkspace is a runtime-2 agent's workspace: a repository the node
// mirrors and the commit the agent starts from.
type AgentWorkspace struct {
	Repo string `json:"repo"`
	Base string `json:"base"`
}

var (
	workspaceRepoRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)
	commitRE        = regexp.MustCompile(`^[0-9a-f]{40}$`)
	contextDigestRE = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
	nativeScopeRE   = regexp.MustCompile(`^[A-Za-z0-9._:/-]{1,128}$`)
	nativeSessionRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)
	nativeJobIDRE   = regexp.MustCompile(`^[A-Za-z0-9._-]{1,128}$`)
	eventNameRE     = regexp.MustCompile(`^[A-Za-z0-9._:-]{1,64}$`)
)

// ValidEventName reports whether s is a safe SSE event name / event kind
// token: 1..64 ASCII bytes from [A-Za-z0-9._:-], never CR/LF/NUL, whitespace,
// or other control characters.
func ValidEventName(s string) bool { return eventNameRE.MatchString(s) }

// Validate checks a NativeResumeSpec's fields and pairing invariants.
func (n NativeResumeSpec) Validate() error {
	if !nativeScopeRE.MatchString(n.Scope) {
		return errors.New("agent inputs: native_resume.scope invalid")
	}
	if (n.SessionID == "") != (n.ContentSHA256 == "") {
		return errors.New("agent inputs: native_resume session_id and content_sha256 must be paired")
	}
	if n.SessionID != "" {
		if !nativeSessionRE.MatchString(n.SessionID) || strings.Contains(n.SessionID, "..") {
			return fmt.Errorf("agent inputs: native_resume.session_id %q invalid", n.SessionID)
		}
		if !ValidContextDigest(n.ContentSHA256) {
			return errors.New("agent inputs: native_resume.content_sha256 must be sha256:<64 lowercase hex>")
		}
		if n.SourceJobID != "" && (!nativeJobIDRE.MatchString(n.SourceJobID) || n.SourceJobID == "." || n.SourceJobID == "..") {
			return fmt.Errorf("agent inputs: native_resume.source_job_id %q invalid", n.SourceJobID)
		}
		return nil
	}
	if n.SourceJobID != "" || n.SourceLeaseEpoch != 0 {
		return errors.New("agent inputs: native_resume source binding requires session_id and content_sha256")
	}
	return nil
}

// ValidContextDigest reports whether d is a context pack digest:
// "sha256:" and 64 lowercase hex digits, nothing else.
func ValidContextDigest(d string) bool { return contextDigestRE.MatchString(d) }

// Validate checks a workspace: a plain repository name and a 40-hex base.
func (w AgentWorkspace) Validate() error {
	if !workspaceRepoRE.MatchString(w.Repo) || strings.Contains(w.Repo, "..") {
		return fmt.Errorf("agent inputs: workspace repo %q", w.Repo)
	}
	if !commitRE.MatchString(w.Base) {
		return fmt.Errorf("agent inputs: workspace base %q is not a 40-hex commit", w.Base)
	}
	return nil
}

var engineRE = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,31}$`)
var executionProfileRE = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,63}$`)

// ValidEngine reports whether name is a valid agent engine identifier.
func ValidEngine(name string) bool { return engineRE.MatchString(name) }

// ValidExecutionProfile reports whether profile is a valid per-node execution profile name.
func ValidExecutionProfile(profile string) bool { return executionProfileRE.MatchString(profile) }

// EngineHomeKey returns the canonical lookup key in AgentEngineHomes.
// Empty profile selects the engine default; non-empty selects "<engine>:<profile>".
func EngineHomeKey(engine, profile string) string {
	if profile == "" {
		return engine
	}
	return engine + ":" + profile
}

// SplitEngineHomeKey parses "<engine>" or "<engine>:<profile>".
func SplitEngineHomeKey(key string) (engine, profile string, ok bool) {
	eng, prof, hasColon := strings.Cut(key, ":")
	if !ValidEngine(eng) {
		return "", "", false
	}
	if !hasColon {
		return eng, "", true
	}
	if !ValidExecutionProfile(prof) {
		return "", "", false
	}
	return eng, prof, true
}

// ValidEngineHomeKey reports whether key is "<engine>" or "<engine>:<profile>".
func ValidEngineHomeKey(key string) bool {
	_, _, ok := SplitEngineHomeKey(key)
	return ok
}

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
		if !ValidEventName(d.EventKind) {
			return fmt.Errorf("agent_events: events[%d].kind.detail.event_kind %q invalid", i, d.EventKind)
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

// ParseAgentGrantInputs decodes and validates typed `Grant.Inputs` for
// `JobKindAgent`. An unknown key is refused: a field this node does not
// know (a context_digest to an older node) is never silently dropped.
func ParseAgentGrantInputs(raw json.RawMessage) (AgentGrantInputs, error) {
	var in AgentGrantInputs
	if len(bytes.TrimSpace(raw)) == 0 {
		return in, errors.New("agent inputs: empty")
	}
	if err := ValidateJSON(raw); err != nil {
		return in, fmt.Errorf("agent inputs: %w", err)
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&in); err != nil {
		return AgentGrantInputs{}, fmt.Errorf("agent inputs: %w", err)
	}
	if in.StructuredDriver && (!ValidRuntimeID(in.SessionID) || in.DriverKind == "" || in.DriverKind != StructuredDriverKind(in.Engine)) {
		return AgentGrantInputs{}, errors.New("agent inputs: invalid structured session or driver")
	}
	if !ValidEngine(in.Engine) {
		return AgentGrantInputs{}, fmt.Errorf("agent inputs: invalid engine %q", in.Engine)
	}
	if in.ExecutionProfile != "" && !ValidExecutionProfile(in.ExecutionProfile) {
		return AgentGrantInputs{}, fmt.Errorf("agent inputs: invalid execution_profile %q", in.ExecutionProfile)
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
	if in.NativeResume != nil {
		if in.PromptMode != "oneshot" || in.ResumeNativeSessionID != "" || in.Workspace == nil {
			return AgentGrantInputs{}, errors.New("agent inputs: native_resume requires oneshot with workspace and no resume_native_session_id")
		}
		if err := in.NativeResume.Validate(); err != nil {
			return AgentGrantInputs{}, err
		}
	}
	if in.Workspace != nil {
		if err := in.Workspace.Validate(); err != nil {
			return AgentGrantInputs{}, err
		}
		if in.WorkingDir != "" {
			return AgentGrantInputs{}, errors.New("agent inputs: workspace and working_dir are exclusive")
		}
	}
	if in.ContextDigest != "" {
		if !ValidContextDigest(in.ContextDigest) {
			return AgentGrantInputs{}, fmt.Errorf("agent inputs: context_digest %q is not sha256:<64 lowercase hex>", in.ContextDigest)
		}
		if in.Workspace == nil {
			return AgentGrantInputs{}, errors.New("agent inputs: context_digest needs a workspace")
		}
	}
	if in.SnapshotDigest != "" && !ValidSnapshotDigest(in.SnapshotDigest) {
		return AgentGrantInputs{}, fmt.Errorf("agent inputs: snapshot_digest %q is not sha256:<64 lowercase hex>", in.SnapshotDigest)
	}
	return in, nil
}
