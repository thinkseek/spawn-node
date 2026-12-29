package agentbackend

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode"
)

var (
	ErrUnsupportedCapability = errors.New("agentbackend: unsupported capability")
	ErrStaleRequest          = errors.New("agentbackend: stale request")
)

type CapabilityError struct {
	Backend    BackendID
	Capability Capability
	Action     ActionKind
}
type StaleRequestError struct{ RequestID, Reason string }

func (e *CapabilityError) Error() string {
	return fmt.Sprintf("agentbackend(%s): unsupported capability %q for %q", e.Backend, e.Capability, e.Action)
}
func (e *CapabilityError) Unwrap() error { return ErrUnsupportedCapability }
func (e *StaleRequestError) Error() string {
	return fmt.Sprintf("agentbackend: stale request %q (%s)", e.RequestID, e.Reason)
}
func (e *StaleRequestError) Unwrap() error { return ErrStaleRequest }

// SessionIdentity binds a session to a backend; non-zero PID requires StartTimeTicks.
type SessionIdentity struct {
	Backend        BackendID `json:"backend"`
	NativeID       string    `json:"native_id"`
	HomeID         string    `json:"home_id,omitempty"`
	Cwd            string    `json:"cwd,omitempty"`
	PID            uint32    `json:"pid,omitempty"`
	StartTimeTicks uint64    `json:"start_time_ticks,omitempty"`
}

func (s SessionIdentity) Validate() error {
	if !s.Backend.Valid() || strings.TrimSpace(s.NativeID) == "" || strings.IndexFunc(s.NativeID, unicode.IsControl) >= 0 {
		return fmt.Errorf("agentbackend: invalid session identity (%s/%q)", s.Backend, s.NativeID)
	}
	if s.PID != 0 && s.StartTimeTicks == 0 {
		return fmt.Errorf("agentbackend(%s): pid %d requires non-zero start_time_ticks", s.Backend, s.PID)
	}
	return nil
}
func (s SessionIdentity) SameProcess(o SessionIdentity) bool {
	return s.PID != 0 && s.StartTimeTicks != 0 && s.PID == o.PID && s.StartTimeTicks == o.StartTimeTicks
}

// UsageSnapshot reports authoritative usage without estimating or zero-filling.
type UsageSnapshot struct {
	ExecutedModel     string `json:"executed_model,omitempty"`
	RequestedModel    string `json:"requested_model,omitempty"`
	InputTokens       *int64 `json:"input_tokens,omitempty"`
	OutputTokens      *int64 `json:"output_tokens,omitempty"`
	CacheReadTokens   *int64 `json:"cache_read_tokens,omitempty"`
	CacheWriteTokens  *int64 `json:"cache_write_tokens,omitempty"`
	RetryAfterMs      *int64 `json:"retry_after_ms,omitempty"`
	Source            string `json:"source,omitempty"`
	UnavailableReason string `json:"unavailable_reason,omitempty"`
}

func (u UsageSnapshot) Validate() error {
	hasCount := false
	for _, p := range []*int64{u.InputTokens, u.OutputTokens, u.CacheReadTokens, u.CacheWriteTokens} {
		if p != nil && *p < 0 {
			return errors.New("agentbackend: negative token count")
		}
		hasCount = hasCount || p != nil
	}
	if u.RetryAfterMs != nil && *u.RetryAfterMs < 0 {
		return errors.New("agentbackend: negative retry_after_ms")
	}
	if !hasCount && strings.TrimSpace(u.UnavailableReason) == "" {
		return errors.New("agentbackend: usage without counts must set unavailable_reason")
	}
	if hasCount && strings.TrimSpace(u.Source) == "" {
		return errors.New("agentbackend: usage with counts must set source")
	}
	return nil
}

type (
	TurnEventKind string
	ActionKind    string
	LifecycleOp   string
)

const (
	EventStarted, EventPhase, EventDelta, EventUsage                           TurnEventKind = "started", "phase", "delta", "usage"
	EventApprovalRequested, EventQuestionRequested, EventCompleted, EventError TurnEventKind = "approval_requested", "question_requested", "completed", "error"

	ActionSend, ActionInterrupt, ActionForceStop                    ActionKind = "send", "interrupt", "force_stop"
	ActionRespondApproval, ActionRespondQuestion, ActionSwitchModel ActionKind = "respond_approval", "respond_question", "switch_model"
	ActionCreate, ActionLifecycle, ActionFork, ActionInspect        ActionKind = "create", "lifecycle", "fork", "inspect"

	LifecycleSettle, LifecycleArchive, LifecyclePin, LifecycleUnpin, LifecycleAttach LifecycleOp = "settle", "archive", "pin", "unpin", "attach"
)

type TurnEvent struct {
	Seq       uint64         `json:"seq"`
	Kind      TurnEventKind  `json:"kind"`
	Phase     AgentPhase     `json:"phase,omitempty"`
	Text      string         `json:"text,omitempty"`
	RequestID string         `json:"request_id,omitempty"`
	Usage     *UsageSnapshot `json:"usage,omitempty"`
	Err       string         `json:"err,omitempty"`
	Timestamp time.Time      `json:"timestamp"`
}
type TurnOutcome struct {
	Phase     AgentPhase     `json:"phase"`
	FinalText string         `json:"final_text,omitempty"`
	Usage     *UsageSnapshot `json:"usage,omitempty"`
	Err       string         `json:"err,omitempty"`
	Truncated bool           `json:"truncated,omitempty"`
}
type LaunchRequest struct {
	Session        SessionIdentity `json:"session"`
	Prompt         string          `json:"prompt"`
	Model          string          `json:"model,omitempty"`
	ResumeNativeID string          `json:"resume_native_id,omitempty"`
	Args           []string        `json:"args,omitempty"`
	Env            []string        `json:"env,omitempty"`
	Unattended     bool            `json:"unattended,omitempty"`
	MaxOutputBytes int64           `json:"max_output_bytes,omitempty"`
}
type RunHandle interface {
	Identity() SessionIdentity
	Events() <-chan TurnEvent
	Cancel(ctx context.Context) error
	Wait(ctx context.Context) (TurnOutcome, error)
}
type Executor interface {
	Launch(ctx context.Context, req LaunchRequest) (RunHandle, error)
}
type SessionRecord struct {
	Identity    SessionIdentity `json:"identity"`
	Title       string          `json:"title,omitempty"`
	Observation Observation     `json:"observation"`
}
type Monitor interface {
	Discover(ctx context.Context) ([]SessionRecord, error)
	Observe(ctx context.Context, target SessionIdentity) (Observation, error)
}

// Action is the closed sum type accepted by Controller.Control.
type Action interface {
	Kind() ActionKind
	RequiredCapability() Capability
	Validate() error
	sealedAction()
}

type actionMarker struct{}

func (actionMarker) sealedAction()   {}
func (actionMarker) Validate() error { return nil }

type SendAction struct {
	actionMarker
	Text           string `json:"text"`
	IdempotencyKey string `json:"idempotency_key,omitempty"`
}
type InterruptAction struct {
	actionMarker
	Reason string `json:"reason,omitempty"`
}
type ForceStopAction struct {
	actionMarker
	Reason  string `json:"reason,omitempty"`
	GraceMs int64  `json:"grace_ms,omitempty"`
}
type RespondApprovalAction struct {
	actionMarker
	RequestID string `json:"request_id"`
	Allow     bool   `json:"allow"`
	Reason    string `json:"reason,omitempty"`
}
type Attachment struct {
	Name     string `json:"name"`
	MIMEType string `json:"mime_type,omitempty"`
	Path     string `json:"path,omitempty"`
	Digest   string `json:"digest,omitempty"`
}
type RespondQuestionAction struct {
	actionMarker
	RequestID               string                  `json:"request_id"`
	Answers                 map[string][]string     `json:"answers"`
	AttachmentsByQuestionID map[string][]Attachment `json:"attachments_by_question_id,omitempty"`
}
type SwitchModelAction struct {
	actionMarker
	Model  string `json:"model"`
	Effort string `json:"effort,omitempty"`
}
type CreateAction struct {
	actionMarker
	Cwd    string `json:"cwd"`
	Prompt string `json:"prompt,omitempty"`
	Model  string `json:"model,omitempty"`
	Title  string `json:"title,omitempty"`
}
type LifecycleAction struct {
	actionMarker
	Op LifecycleOp `json:"op"`
}
type ForkAction struct {
	actionMarker
	FromTurn uint64 `json:"from_turn,omitempty"`
	Title    string `json:"title,omitempty"`
}
type InspectAction struct {
	actionMarker
	IncludeActivity bool `json:"include_activity,omitempty"`
}

func (SendAction) Kind() ActionKind                          { return ActionSend }
func (SendAction) RequiredCapability() Capability            { return CapSend }
func (a SendAction) Validate() error                         { return nonEmpty(a.Text, "send.text") }
func (InterruptAction) Kind() ActionKind                     { return ActionInterrupt }
func (InterruptAction) RequiredCapability() Capability       { return CapInterrupt }
func (ForceStopAction) Kind() ActionKind                     { return ActionForceStop }
func (ForceStopAction) RequiredCapability() Capability       { return CapForceStop }
func (a ForceStopAction) Validate() error                    { return nonNeg(a.GraceMs, "grace_ms") }
func (RespondApprovalAction) Kind() ActionKind               { return ActionRespondApproval }
func (RespondApprovalAction) RequiredCapability() Capability { return CapRespondApproval }
func (a RespondApprovalAction) Validate() error              { return nonEmpty(a.RequestID, "request_id") }
func (RespondQuestionAction) Kind() ActionKind               { return ActionRespondQuestion }
func (RespondQuestionAction) RequiredCapability() Capability { return CapRespondQuestion }
func (a RespondQuestionAction) Validate() error {
	if err := nonEmpty(a.RequestID, "request_id"); err != nil || len(a.Answers) == 0 {
		return cmp.Or(err, errors.New("agentbackend: respond_question.answers required"))
	}
	for k, vals := range a.Answers {
		if strings.TrimSpace(k) == "" || len(vals) == 0 {
			return fmt.Errorf("agentbackend: invalid answer entry %q", k)
		}
	}
	for qid, atts := range a.AttachmentsByQuestionID {
		for _, att := range atts {
			if strings.TrimSpace(qid) == "" || strings.TrimSpace(att.Name) == "" {
				return errors.New("agentbackend: invalid question attachment")
			}
		}
	}
	return nil
}
func (SwitchModelAction) Kind() ActionKind               { return ActionSwitchModel }
func (SwitchModelAction) RequiredCapability() Capability { return CapSwitchModel }
func (a SwitchModelAction) Validate() error              { return nonEmpty(a.Model, "switch_model.model") }
func (CreateAction) Kind() ActionKind                    { return ActionCreate }
func (CreateAction) RequiredCapability() Capability      { return CapCreate }
func (a CreateAction) Validate() error                   { return nonEmpty(a.Cwd, "create.cwd") }
func (LifecycleAction) Kind() ActionKind                 { return ActionLifecycle }
func (a LifecycleAction) RequiredCapability() Capability {
	return map[LifecycleOp]Capability{
		LifecycleSettle: CapSettle, LifecycleArchive: CapArchive,
		LifecyclePin: CapPin, LifecycleUnpin: CapPin, LifecycleAttach: CapAttach,
	}[a.Op]
}
func (a LifecycleAction) Validate() error {
	if a.RequiredCapability() == "" {
		return fmt.Errorf("agentbackend: invalid lifecycle op %q", a.Op)
	}
	return nil
}
func (ForkAction) Kind() ActionKind                  { return ActionFork }
func (ForkAction) RequiredCapability() Capability    { return CapFork }
func (InspectAction) Kind() ActionKind               { return ActionInspect }
func (InspectAction) RequiredCapability() Capability { return CapObservePhase }

func nonEmpty(v, f string) error {
	if strings.TrimSpace(v) == "" {
		return fmt.Errorf("agentbackend: %s is required", f)
	}
	return nil
}
func nonNeg(v int64, f string) error {
	if v < 0 {
		return fmt.Errorf("agentbackend: negative %s", f)
	}
	return nil
}

type ActionEnvelope struct {
	Kind    ActionKind      `json:"kind"`
	Payload json.RawMessage `json:"payload"`
}

func MarshalAction(a Action) ([]byte, error) {
	if a == nil {
		return nil, errors.New("agentbackend: nil action")
	}
	if err := a.Validate(); err != nil {
		return nil, err
	}
	raw, err := json.Marshal(a)
	if err != nil {
		return nil, err
	}
	return json.Marshal(ActionEnvelope{Kind: a.Kind(), Payload: raw})
}

func decodeAction[T Action](raw json.RawMessage) (Action, error) {
	if len(raw) == 0 || string(raw) == "null" {
		return nil, errors.New("agentbackend: missing action payload")
	}
	var a T
	if err := json.Unmarshal(raw, &a); err != nil {
		return nil, err
	}
	return a, a.Validate()
}

var actionDecoders = map[ActionKind]func(json.RawMessage) (Action, error){
	ActionSend: decodeAction[SendAction], ActionInterrupt: decodeAction[InterruptAction],
	ActionForceStop: decodeAction[ForceStopAction], ActionRespondApproval: decodeAction[RespondApprovalAction],
	ActionRespondQuestion: decodeAction[RespondQuestionAction], ActionSwitchModel: decodeAction[SwitchModelAction],
	ActionCreate: decodeAction[CreateAction], ActionLifecycle: decodeAction[LifecycleAction],
	ActionFork: decodeAction[ForkAction], ActionInspect: decodeAction[InspectAction],
}

func UnmarshalAction(data []byte) (Action, error) {
	var env ActionEnvelope
	if err := json.Unmarshal(data, &env); err != nil {
		return nil, err
	}
	if fn := actionDecoders[env.Kind]; fn != nil {
		return fn(env.Payload)
	}
	return nil, fmt.Errorf("agentbackend: unknown action kind %q", env.Kind)
}

type ActionResult struct {
	Accepted    bool             `json:"accepted"`
	RequestID   string           `json:"request_id,omitempty"`
	NewSession  *SessionIdentity `json:"new_session,omitempty"`
	Observation *Observation     `json:"observation,omitempty"`
	Detail      string           `json:"detail,omitempty"`
}
type Controller interface {
	Control(ctx context.Context, target SessionIdentity, action Action) (ActionResult, error)
}
type ArchiveRequest struct {
	SourcePath string `json:"source_path"`
	MaxBytes   int64  `json:"max_bytes,omitempty"`
}
type ArchiveReceipt struct {
	BytesWritten int64  `json:"bytes_written"`
	Redacted     bool   `json:"redacted"`
	SHA256       string `json:"sha256"`
}
type Archivist interface {
	ReadUsage(ctx context.Context, target SessionIdentity) (UsageSnapshot, error)
	ArchiveRaw(ctx context.Context, target SessionIdentity, req ArchiveRequest) (ArchiveReceipt, error)
}
type Entry struct {
	Descriptor Descriptor
	Executor   Executor
	Monitor    Monitor
	Controller Controller
	Archivist  Archivist
}

func (e Entry) Validate() error {
	if err := e.Descriptor.Validate(); err != nil {
		return err
	}
	checks := []struct {
		p     Pillar
		isNil bool
	}{
		{PillarExecutor, e.Executor == nil}, {PillarMonitor, e.Monitor == nil},
		{PillarController, e.Controller == nil}, {PillarArchivist, e.Archivist == nil},
	}
	for _, c := range checks {
		if e.Descriptor.RequiresPillar(c.p) && c.isNil {
			return fmt.Errorf("agentbackend(%s): %s declared with nil implementation", e.Descriptor.ID, c.p)
		}
	}
	return nil
}

type aliasEntry struct {
	token string
	id    BackendID
}

// Registry is a thread-safe backend registry with alias dedup and ASCII word-boundary matching.
type Registry struct {
	mu      sync.RWMutex
	entries map[BackendID]Entry
	exact   map[string]BackendID
	aliases []aliasEntry
}

func NewRegistry() *Registry {
	return &Registry{entries: make(map[BackendID]Entry), exact: make(map[string]BackendID)}
}

func (r *Registry) Register(entry Entry) error {
	if err := entry.Validate(); err != nil {
		return err
	}
	id := entry.Descriptor.ID
	tokens := append([]string{strings.ToLower(string(id))}, slices.Collect(func(yield func(string) bool) {
		for _, a := range entry.Descriptor.Aliases {
			if !yield(strings.ToLower(a)) {
				return
			}
		}
	})...)
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, exists := r.entries[id]; exists {
		return fmt.Errorf("agentbackend: duplicate backend id %q", id)
	}
	for _, tok := range tokens {
		if owner, clash := r.exact[tok]; clash {
			return fmt.Errorf("agentbackend(%s): alias %q collides with %q", id, tok, owner)
		}
	}
	r.entries[id] = entry
	for _, tok := range tokens {
		r.exact[tok] = id
		r.aliases = append(r.aliases, aliasEntry{token: tok, id: id})
	}
	slices.SortFunc(r.aliases, func(a, b aliasEntry) int {
		return cmp.Or(cmp.Compare(len(b.token), len(a.token)), cmp.Compare(a.id, b.id), cmp.Compare(a.token, b.token))
	})
	return nil
}

func (r *Registry) Get(id BackendID) (Entry, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	e, ok := r.entries[id]
	return e, ok
}
func (r *Registry) MatchExact(name string) (Entry, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	id, ok := r.exact[strings.ToLower(strings.TrimSpace(name))]
	return r.entries[id], ok
}
func (r *Registry) MatchText(text string) (Entry, bool) {
	lower := strings.ToLower(text)
	r.mu.RLock()
	defer r.mu.RUnlock()
	for _, a := range r.aliases {
		if containsASCIIWord(lower, a.token) {
			return r.entries[a.id], true
		}
	}
	return Entry{}, false
}
func (r *Registry) List() []Entry {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]Entry, 0, len(r.entries))
	for _, e := range r.entries {
		out = append(out, e)
	}
	slices.SortFunc(out, func(a, b Entry) int { return cmp.Compare(a.Descriptor.ID, b.Descriptor.ID) })
	return out
}

func isASCIIWordChar(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') || b == '_' || b == '-'
}

func containsASCIIWord(haystack, needle string) bool {
	for off := 0; needle != "" && off <= len(haystack)-len(needle); {
		idx := strings.Index(haystack[off:], needle)
		if idx < 0 {
			return false
		}
		start, end := off+idx, off+idx+len(needle)
		if (start == 0 || !isASCIIWordChar(haystack[start-1])) && (end == len(haystack) || !isASCIIWordChar(haystack[end])) {
			return true
		}
		off = start + 1
	}
	return false
}
