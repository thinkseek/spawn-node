package proto

import (
	"crypto/ed25519"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
)

const (
	// BridgeWSSubprotocol is the RFC 6455 Sec-WebSocket-Protocol negotiated on GET /node/v1/terminal-bridge.
	BridgeWSSubprotocol = "spawn-node-bridge.v1"
	// HeaderServerTimeMs carries the signed gateway clock on HTTP 101 Switching Protocols upgrades.
	HeaderServerTimeMs = "Spawn-Server-Time-Ms"

	// InventoryTTLs matches the gateway's 15s freshness window; the node pushes updates and 8s keepalives.
	InventoryTTLSecs    = 15
	MaxTerminalsPerPush = 256
	MaxBridgeWSPayload  = 256 * 1024
	MaxStreamIDLen      = 64
	MaxSnapshotVTBytes  = 192 * 1024
	BinaryFrameVersion  = 1
	WireData            = 0
	WireCredit          = 1
	WireClose           = 2
	WireResize          = 3
)

// BridgeScope mirrors Rust BridgeScope ("spawn_managed_only" | "all").
type BridgeScope string

const (
	BridgeScopeSpawnManagedOnly BridgeScope = "spawn_managed_only"
	BridgeScopeAll              BridgeScope = "all"
)

// Valid reports whether s is a valid BridgeScope value.
func (s BridgeScope) Valid() bool {
	return s == BridgeScopeSpawnManagedOnly || s == BridgeScopeAll
}

// AgentStatus mirrors spawn_core::port::AgentStatus lowercase strings.
type AgentStatus string

const (
	AgentStatusIdle    AgentStatus = "idle"
	AgentStatusWorking AgentStatus = "working"
	AgentStatusBlocked AgentStatus = "blocked"
	AgentStatusUnknown AgentStatus = "unknown"
)

// Valid reports whether a is a valid AgentStatus wire string.
func (a AgentStatus) Valid() bool {
	switch a {
	case AgentStatusIdle, AgentStatusWorking, AgentStatusBlocked, AgentStatusUnknown:
		return true
	}
	return false
}

// IsSafeBridgeIdent validates ASCII identifiers (`^[A-Za-z0-9][A-Za-z0-9._-]*$` without "..").
func IsSafeBridgeIdent(v string, maxLen int) bool {
	if len(v) == 0 || len(v) > maxLen || strings.Contains(v, "..") {
		return false
	}
	if !isASCIIAlnum(v[0]) {
		return false
	}
	for i := 1; i < len(v); i++ {
		b := v[i]
		if !isASCIIAlnum(b) && b != '.' && b != '_' && b != '-' {
			return false
		}
	}
	return true
}

// IsSafeLocalTerminal validates a node-local terminal identifier (`1..=128` safe ASCII, no slashes or "..").
func IsSafeLocalTerminal(v string) bool {
	return IsSafeBridgeIdent(v, MaxNodeLocalTerminalBytes)
}

// IsSafeStreamID validates a bridge request or attach stream identifier.
func IsSafeStreamID(v string) bool {
	return IsSafeBridgeIdent(v, MaxStreamIDLen)
}

func hasNUL(s string) bool {
	return strings.IndexByte(s, 0) >= 0
}

// BridgeOscStatus mirrors herdr-core OSC 7501 status metadata without floats.
type BridgeOscStatus struct {
	State    string  `json:"state"`
	Kind     *string `json:"kind,omitempty"`
	Progress *uint8  `json:"progress,omitempty"`
	App      string  `json:"app"`
	Title    string  `json:"title"`
	Msg      string  `json:"msg"`
}

// Validate checks NUL safety and bounded progress percentages.
func (o *BridgeOscStatus) Validate() error {
	if hasNUL(o.State) || (o.Kind != nil && hasNUL(*o.Kind)) ||
		hasNUL(o.App) || hasNUL(o.Title) || hasNUL(o.Msg) {
		return errors.New("bridge: invalid osc_status NUL byte")
	}
	if o.Progress != nil && *o.Progress > 100 {
		return errors.New("bridge: osc_status progress > 100")
	}
	return nil
}

// BridgeTerminalOrigin mirrors spawn_core::tui::TerminalOrigin tagged `"kind"`.
type BridgeTerminalOrigin struct {
	Kind         string  `json:"kind"`
	OwnerSession string  `json:"owner_session,omitempty"`
	TerminalName string  `json:"terminal_name,omitempty"`
	Workspace    *string `json:"workspace,omitempty"`
}

// Validate checks closed-domain origin variants and NUL bytes.
func (o BridgeTerminalOrigin) Validate() error {
	switch o.Kind {
	case "spawn_managed":
		if o.OwnerSession == "" || o.TerminalName == "" ||
			hasNUL(o.OwnerSession) || hasNUL(o.TerminalName) ||
			(o.Workspace != nil && hasNUL(*o.Workspace)) {
			return errors.New("bridge: invalid spawn_managed origin")
		}
	case "external":
		if o.OwnerSession != "" || o.TerminalName != "" || o.Workspace != nil {
			return errors.New("bridge: external origin carries managed fields")
		}
	default:
		return fmt.Errorf("bridge: unknown origin kind %q", o.Kind)
	}
	return nil
}

// BridgeExitCause mirrors spawn_core::tui::ExitCause tagged `"kind"`.
type BridgeExitCause struct {
	Kind   string  `json:"kind"`
	Code   *int32  `json:"code,omitempty"`
	Signal *int32  `json:"signal,omitempty"`
	Reason *string `json:"reason,omitempty"`
}

// Validate checks mutually exclusive exit causes.
func (c BridgeExitCause) Validate() error {
	switch c.Kind {
	case "code":
		if c.Code == nil || c.Signal != nil || c.Reason != nil {
			return errors.New("bridge: invalid code exit cause")
		}
	case "signal":
		if c.Signal == nil || c.Code != nil || c.Reason != nil {
			return errors.New("bridge: invalid signal exit cause")
		}
	case "lost":
		if c.Code != nil || c.Signal != nil || (c.Reason != nil && hasNUL(*c.Reason)) {
			return errors.New("bridge: invalid lost exit cause")
		}
	default:
		return fmt.Errorf("bridge: unknown exit cause %q", c.Kind)
	}
	return nil
}

// BridgeTerminalLiveState mirrors spawn_core::tui::TerminalLiveState tagged `"state"`.
type BridgeTerminalLiveState struct {
	State string           `json:"state"`
	PID   *uint32          `json:"pid,omitempty"`
	Cause *BridgeExitCause `json:"cause,omitempty"`
}

// MarshalJSON writes Rust-compatible externally-null-safe Live/Exited variants.
func (s BridgeTerminalLiveState) MarshalJSON() ([]byte, error) {
	switch s.State {
	case "live":
		return json.Marshal(struct {
			State string  `json:"state"`
			PID   *uint32 `json:"pid"`
		}{State: "live", PID: s.PID})
	case "exited":
		if s.Cause == nil {
			return nil, errors.New("bridge: exited state missing cause")
		}
		return json.Marshal(struct {
			State string           `json:"state"`
			Cause *BridgeExitCause `json:"cause"`
		}{State: "exited", Cause: s.Cause})
	default:
		return nil, fmt.Errorf("bridge: invalid live state %q", s.State)
	}
}

// Validate checks live/exited state consistency.
func (s BridgeTerminalLiveState) Validate() error {
	switch s.State {
	case "live":
		if s.Cause != nil {
			return errors.New("bridge: live state cannot carry cause")
		}
		return nil
	case "exited":
		if s.Cause == nil || s.PID != nil {
			return errors.New("bridge: exited state requires cause and nil pid")
		}
		return s.Cause.Validate()
	default:
		return fmt.Errorf("bridge: unknown terminal state %q", s.State)
	}
}

// BridgeSessionAttachment mirrors spawn_core::agent_events::SessionAttachment.
type BridgeSessionAttachment struct {
	Path            string  `json:"path"`
	Format          string  `json:"format"`
	Method          string  `json:"method"`
	Confidence      string  `json:"confidence"`
	NativeSessionID *string `json:"native_session_id,omitempty"`
	Cwd             *string `json:"cwd,omitempty"`
}

// BridgeTerminalTelemetry mirrors spawn_core::agent_events::TerminalTelemetrySummary.
type BridgeTerminalTelemetry struct {
	ProcessCount    int     `json:"process_count"`
	ChildCount      int     `json:"child_count"`
	TotalRSSKiB     uint64  `json:"total_rss_kib"`
	ActiveCommand   *string `json:"active_command,omitempty"`
	DiscoveryStatus string  `json:"discovery_status"`
	SessionBytes    *uint64 `json:"session_bytes,omitempty"`
	SessionMtimeMs  *int64  `json:"session_mtime_ms,omitempty"`
}

// NodeTerminalSummary mirrors spawn_node_proto::terminal_bridge::NodeTerminalSummary.
type NodeTerminalSummary struct {
	Local       string                   `json:"local"`
	Name        *string                  `json:"name,omitempty"`
	Origin      BridgeTerminalOrigin     `json:"origin"`
	State       BridgeTerminalLiveState  `json:"state"`
	Cwd         string                   `json:"cwd"`
	Title       string                   `json:"title"`
	Argv        []string                 `json:"argv"`
	Labels      map[string]string        `json:"labels"`
	Cols        uint16                   `json:"cols"`
	Rows        uint16                   `json:"rows"`
	Agent       *string                  `json:"agent,omitempty"`
	AgentStatus AgentStatus              `json:"agent_status"`
	Session     *BridgeSessionAttachment `json:"session,omitempty"`
	Telemetry   *BridgeTerminalTelemetry `json:"telemetry,omitempty"`
	Turn        uint64                   `json:"turn"`
	Keep        bool                     `json:"keep"`
}

// Normalize ensures non-nil slices/maps so Go never marshals `null` where Rust requires `[]` / `{}`.
func (t *NodeTerminalSummary) Normalize() {
	if t.Argv == nil {
		t.Argv = []string{}
	}
	if t.Labels == nil {
		t.Labels = map[string]string{}
	}
	if !t.AgentStatus.Valid() {
		t.AgentStatus = AgentStatusUnknown
	}
}

// Validate checks bounds and NUL safety across all NodeTerminalSummary fields.
func (t *NodeTerminalSummary) Validate() error {
	if !IsSafeLocalTerminal(t.Local) || (t.Name != nil && hasNUL(*t.Name)) ||
		hasNUL(t.Cwd) || hasNUL(t.Title) || (t.Agent != nil && hasNUL(*t.Agent)) {
		return errors.New("bridge: invalid terminal summary string field")
	}
	if err := t.Origin.Validate(); err != nil {
		return err
	}
	if err := t.State.Validate(); err != nil {
		return err
	}
	for _, a := range t.Argv {
		if hasNUL(a) {
			return errors.New("bridge: invalid argv NUL byte")
		}
	}
	for k, v := range t.Labels {
		if hasNUL(k) || hasNUL(v) {
			return errors.New("bridge: invalid label NUL byte")
		}
	}
	if !t.AgentStatus.Valid() {
		return fmt.Errorf("bridge: invalid agent_status %q", t.AgentStatus)
	}
	return nil
}

// TerminalInventoryPush is pushed from node to gateway on connect, change, and keepalive ticks.
type TerminalInventoryPush struct {
	Seq       uint64                `json:"seq"`
	Terminals []NodeTerminalSummary `json:"terminals"`
}

// BridgeSnapshotRequest asks a node to capture one raw terminal screen snapshot.
type BridgeSnapshotRequest struct {
	ID    string      `json:"id"`
	Local string      `json:"local"`
	Scope BridgeScope `json:"scope"`
}

// RemoteRawSnapshot mirrors spawn_node_proto::terminal_bridge::RemoteRawSnapshot.
type RemoteRawSnapshot struct {
	Local       string                  `json:"local"`
	Origin      BridgeTerminalOrigin    `json:"origin"`
	State       BridgeTerminalLiveState `json:"state"`
	Cols        uint16                  `json:"cols"`
	Rows        uint16                  `json:"rows"`
	Title       *string                 `json:"title,omitempty"`
	RawVT       *string                 `json:"raw_vt,omitempty"`
	RawText     *string                 `json:"raw_text,omitempty"`
	How         *string                 `json:"how,omitempty"`
	Complete    bool                    `json:"complete"`
	Why         *string                 `json:"why,omitempty"`
	OscStatus   *BridgeOscStatus        `json:"osc_status,omitempty"`
	Agent       *string                 `json:"agent,omitempty"`
	AgentStatus AgentStatus             `json:"agent_status"`
	Turn        uint64                  `json:"turn"`
}

// Validate checks bounds and NUL safety of RemoteRawSnapshot.
func (r *RemoteRawSnapshot) Validate() error {
	if !IsSafeLocalTerminal(r.Local) || (r.Title != nil && hasNUL(*r.Title)) ||
		(r.How != nil && hasNUL(*r.How)) || (r.Why != nil && hasNUL(*r.Why)) ||
		(r.Agent != nil && hasNUL(*r.Agent)) {
		return errors.New("bridge: invalid remote snapshot identifier or string")
	}
	if r.RawVT != nil && len(*r.RawVT) > MaxSnapshotVTBytes {
		return errors.New("bridge: raw_vt exceeds 192 KiB cap")
	}
	if r.RawText != nil && len(*r.RawText) > MaxSnapshotVTBytes {
		return errors.New("bridge: raw_text exceeds 192 KiB cap")
	}
	if err := r.Origin.Validate(); err != nil {
		return err
	}
	if err := r.State.Validate(); err != nil {
		return err
	}
	if r.OscStatus != nil {
		if err := r.OscStatus.Validate(); err != nil {
			return err
		}
	}
	if !r.AgentStatus.Valid() {
		return errors.New("bridge: invalid agent_status")
	}
	return nil
}

// BridgeRpcError mirrors spawn_node_proto::terminal_bridge::BridgeRpcError.
type BridgeRpcError struct {
	Status  uint16 `json:"status"`
	Kind    string `json:"kind"`
	Message string `json:"message"`
}

// Validate ensures status code in 400..=599 and NUL-free error fields.
func (e *BridgeRpcError) Validate() error {
	if e.Status < 400 || e.Status > 599 || e.Kind == "" || hasNUL(e.Kind) || hasNUL(e.Message) {
		return errors.New("bridge: invalid rpc error")
	}
	return nil
}

// BridgeSnapshotResponse replies to BridgeSnapshotRequest.
type BridgeSnapshotResponse struct {
	ID       string             `json:"id"`
	Snapshot *RemoteRawSnapshot `json:"snapshot,omitempty"`
	Error    *BridgeRpcError    `json:"error,omitempty"`
}

// BridgeRpcCommand mirrors spawn_node_proto::terminal_bridge::BridgeRpcCommand.
type BridgeRpcCommand struct {
	Method string `json:"method"`

	// terminal.send
	Text          string  `json:"text,omitempty"`
	Force         bool    `json:"force,omitempty"`
	OnlyIf        *string `json:"only_if,omitempty"`
	WaitTimeoutMs *uint64 `json:"wait_timeout_ms,omitempty"`

	// terminal.keys
	Keys []string `json:"keys,omitempty"`

	// terminal.interrupt & terminal.wait
	InterruptTimeoutMs *uint64 `json:"timeout_ms,omitempty"` // also holds terminal.wait timeout_ms; serialized explicitly below
	AfterTurn          *uint64 `json:"after_turn,omitempty"`
	OutputContains     *string `json:"output_contains,omitempty"`
	WaitMs             uint64  `json:"-"`
}

// MarshalJSON writes clean tag-specific fields matching Rust's serde enum representation.
func (c BridgeRpcCommand) MarshalJSON() ([]byte, error) {
	switch c.Method {
	case "terminal.send":
		return json.Marshal(struct {
			Method        string  `json:"method"`
			Text          string  `json:"text"`
			Force         bool    `json:"force"`
			OnlyIf        *string `json:"only_if,omitempty"`
			WaitTimeoutMs *uint64 `json:"wait_timeout_ms,omitempty"`
		}{c.Method, c.Text, c.Force, c.OnlyIf, c.WaitTimeoutMs})
	case "terminal.keys":
		keys := c.Keys
		if keys == nil {
			keys = []string{}
		}
		return json.Marshal(struct {
			Method string   `json:"method"`
			Keys   []string `json:"keys"`
		}{c.Method, keys})
	case "terminal.interrupt":
		return json.Marshal(struct {
			Method    string  `json:"method"`
			TimeoutMs *uint64 `json:"timeout_ms,omitempty"`
		}{c.Method, c.InterruptTimeoutMs})
	case "terminal.wait":
		return json.Marshal(struct {
			Method         string  `json:"method"`
			AfterTurn      *uint64 `json:"after_turn,omitempty"`
			OutputContains *string `json:"output_contains,omitempty"`
			TimeoutMs      uint64  `json:"timeout_ms"`
		}{c.Method, c.AfterTurn, c.OutputContains, c.WaitMs})
	default:
		return nil, fmt.Errorf("bridge: unknown rpc method %q", c.Method)
	}
}

// UnmarshalJSON decodes a strictly allowlisted BridgeRpcCommand variant.
func (c *BridgeRpcCommand) UnmarshalJSON(data []byte) error {
	dec := json.NewDecoder(strings.NewReader(string(data)))
	dec.DisallowUnknownFields()
	var raw struct {
		Method         string   `json:"method"`
		Text           *string  `json:"text"`
		Force          bool     `json:"force"`
		OnlyIf         *string  `json:"only_if"`
		WaitTimeoutMs  *uint64  `json:"wait_timeout_ms"`
		Keys           []string `json:"keys"`
		TimeoutMs      *uint64  `json:"timeout_ms"`
		AfterTurn      *uint64  `json:"after_turn"`
		OutputContains *string  `json:"output_contains"`
	}
	if err := dec.Decode(&raw); err != nil {
		return err
	}
	*c = BridgeRpcCommand{Method: raw.Method}
	switch raw.Method {
	case "terminal.send":
		if raw.Text == nil || raw.Keys != nil || raw.TimeoutMs != nil || raw.AfterTurn != nil || raw.OutputContains != nil {
			return errors.New("bridge: invalid fields for terminal.send")
		}
		c.Text = *raw.Text
		c.Force = raw.Force
		c.OnlyIf = raw.OnlyIf
		c.WaitTimeoutMs = raw.WaitTimeoutMs
	case "terminal.keys":
		if raw.Text != nil || raw.OnlyIf != nil || raw.WaitTimeoutMs != nil || raw.TimeoutMs != nil || raw.AfterTurn != nil || raw.OutputContains != nil || raw.Force {
			return errors.New("bridge: invalid fields for terminal.keys")
		}
		c.Keys = raw.Keys
	case "terminal.interrupt":
		if raw.Text != nil || raw.OnlyIf != nil || raw.WaitTimeoutMs != nil || raw.Keys != nil || raw.AfterTurn != nil || raw.OutputContains != nil || raw.Force {
			return errors.New("bridge: invalid fields for terminal.interrupt")
		}
		c.InterruptTimeoutMs = raw.TimeoutMs
	case "terminal.wait":
		if raw.TimeoutMs == nil || raw.Text != nil || raw.OnlyIf != nil || raw.WaitTimeoutMs != nil || raw.Keys != nil || raw.Force {
			return errors.New("bridge: invalid fields for terminal.wait")
		}
		c.AfterTurn = raw.AfterTurn
		c.OutputContains = raw.OutputContains
		c.WaitMs = *raw.TimeoutMs
	default:
		return fmt.Errorf("bridge: unsupported rpc method %q", raw.Method)
	}
	return c.Validate()
}

// Validate checks bounds and NUL safety of the RPC command.
func (c BridgeRpcCommand) Validate() error {
	switch c.Method {
	case "terminal.send":
		if len(c.Text) > 64*1024 || hasNUL(c.Text) || (c.OnlyIf != nil && hasNUL(*c.OnlyIf)) {
			return errors.New("bridge: invalid terminal.send command")
		}
	case "terminal.keys":
		if len(c.Keys) == 0 || len(c.Keys) > 64 {
			return errors.New("bridge: invalid terminal.keys count")
		}
		for _, k := range c.Keys {
			if k == "" || hasNUL(k) {
				return errors.New("bridge: invalid terminal.keys element")
			}
		}
	case "terminal.interrupt":
	case "terminal.wait":
		if c.OutputContains != nil && hasNUL(*c.OutputContains) {
			return errors.New("bridge: invalid terminal.wait filter")
		}
	default:
		return fmt.Errorf("bridge: unsupported rpc method %q", c.Method)
	}
	return nil
}

// BridgeRpcRequest asks a node to run one allowlisted herdr-core RPC command.
type BridgeRpcRequest struct {
	ID      string           `json:"id"`
	Local   string           `json:"local"`
	Scope   BridgeScope      `json:"scope"`
	Command BridgeRpcCommand `json:"command"`
}

// BridgeRpcResult mirrors spawn_node_proto::terminal_bridge::BridgeRpcResult.
type BridgeRpcResult struct {
	Method   string  `json:"method"`
	Status   *string `json:"status,omitempty"`
	Turn     uint64  `json:"turn,omitempty"`
	Started  *bool   `json:"started,omitempty"`
	Outcome  string  `json:"outcome,omitempty"`
	Key      *string `json:"key,omitempty"`
	Terminal string  `json:"terminal,omitempty"`
	Ended    bool    `json:"ended,omitempty"`
	Reason   string  `json:"reason,omitempty"`
	ExitCode *int32  `json:"exit_code,omitempty"`
	Signal   *int32  `json:"signal,omitempty"`
	From     *string `json:"from,omitempty"`
}

// MarshalJSON encodes variant-exact fields matching Rust serde rules.
func (r BridgeRpcResult) MarshalJSON() ([]byte, error) {
	switch r.Method {
	case "terminal.send":
		return json.Marshal(struct {
			Method  string  `json:"method"`
			Status  *string `json:"status,omitempty"`
			Turn    uint64  `json:"turn"`
			Started *bool   `json:"started,omitempty"`
		}{r.Method, r.Status, r.Turn, r.Started})
	case "terminal.keys":
		return json.Marshal(struct {
			Method string  `json:"method"`
			Status *string `json:"status,omitempty"`
			Turn   uint64  `json:"turn"`
		}{r.Method, r.Status, r.Turn})
	case "terminal.interrupt":
		return json.Marshal(struct {
			Method  string  `json:"method"`
			Outcome string  `json:"outcome"`
			Key     *string `json:"key,omitempty"`
		}{r.Method, r.Outcome, r.Key})
	case "terminal.wait":
		return json.Marshal(struct {
			Method   string  `json:"method"`
			Terminal string  `json:"terminal"`
			Ended    bool    `json:"ended"`
			Reason   string  `json:"reason"`
			ExitCode *int32  `json:"exit_code,omitempty"`
			Signal   *int32  `json:"signal,omitempty"`
			From     *string `json:"from,omitempty"`
			Status   *string `json:"status,omitempty"`
			Turn     uint64  `json:"turn"`
		}{r.Method, r.Terminal, r.Ended, r.Reason, r.ExitCode, r.Signal, r.From, r.Status, r.Turn})
	default:
		return nil, fmt.Errorf("bridge: unsupported rpc result method %q", r.Method)
	}
}

// BridgeRpcResponse replies to BridgeRpcRequest.
type BridgeRpcResponse struct {
	ID     string           `json:"id"`
	Result *BridgeRpcResult `json:"result,omitempty"`
	Error  *BridgeRpcError  `json:"error,omitempty"`
}

// BridgeAttachOpen requests an observe: true attach stream on a node-local terminal.
type BridgeAttachOpen struct {
	StreamID string      `json:"stream_id"`
	Local    string      `json:"local"`
	Scope    BridgeScope `json:"scope"`
	Cols     uint16      `json:"cols"`
	Rows     uint16      `json:"rows"`
}

// BridgeAttachReady acknowledges attach stream opening or refusal.
type BridgeAttachReady struct {
	StreamID            string          `json:"stream_id"`
	ResizeNotifications bool            `json:"resize_notifications"`
	Error               *BridgeRpcError `json:"error,omitempty"`
}

// BridgeAttachCredit carries backpressure ack bytes from browser -> serve -> gateway -> node.
type BridgeAttachCredit struct {
	StreamID string `json:"stream_id"`
	Bytes    uint32 `json:"bytes"`
}

// BridgeAttachClose closes an active attach stream in either direction.
type BridgeAttachClose struct {
	StreamID string `json:"stream_id"`
	Reason   string `json:"reason,omitempty"`
}

// BridgeFrame mirrors spawn_node_proto::terminal_bridge::BridgeFrame tagged `"kind"`.
type BridgeFrame struct {
	Kind         string
	Inventory    *TerminalInventoryPush
	SnapshotReq  *BridgeSnapshotRequest
	SnapshotResp *BridgeSnapshotResponse
	RpcReq       *BridgeRpcRequest
	RpcResp      *BridgeRpcResponse
	AttachOpen   *BridgeAttachOpen
	AttachReady  *BridgeAttachReady
	AttachCredit *BridgeAttachCredit
	AttachClose  *BridgeAttachClose
	TsMs         uint64 // Ping / Pong
}

// Encode serializes one BridgeFrame after validating JSON rules and the 256 KiB cap.
func (f *BridgeFrame) Encode() ([]byte, error) {
	if err := f.Validate(); err != nil {
		return nil, err
	}
	var payload any
	switch f.Kind {
	case "inventory":
		inv := *f.Inventory
		if inv.Terminals == nil {
			inv.Terminals = []NodeTerminalSummary{}
		}
		for i := range inv.Terminals {
			inv.Terminals[i].Normalize()
		}
		payload = struct {
			Kind      string                `json:"kind"`
			Seq       uint64                `json:"seq"`
			Terminals []NodeTerminalSummary `json:"terminals"`
		}{"inventory", inv.Seq, inv.Terminals}
	case "snapshot_req":
		payload = struct {
			Kind  string      `json:"kind"`
			ID    string      `json:"id"`
			Local string      `json:"local"`
			Scope BridgeScope `json:"scope"`
		}{"snapshot_req", f.SnapshotReq.ID, f.SnapshotReq.Local, f.SnapshotReq.Scope}
	case "snapshot_resp":
		payload = struct {
			Kind     string             `json:"kind"`
			ID       string             `json:"id"`
			Snapshot *RemoteRawSnapshot `json:"snapshot,omitempty"`
			Error    *BridgeRpcError    `json:"error,omitempty"`
		}{"snapshot_resp", f.SnapshotResp.ID, f.SnapshotResp.Snapshot, f.SnapshotResp.Error}
	case "rpc_req":
		payload = struct {
			Kind    string           `json:"kind"`
			ID      string           `json:"id"`
			Local   string           `json:"local"`
			Scope   BridgeScope      `json:"scope"`
			Command BridgeRpcCommand `json:"command"`
		}{"rpc_req", f.RpcReq.ID, f.RpcReq.Local, f.RpcReq.Scope, f.RpcReq.Command}
	case "rpc_resp":
		payload = struct {
			Kind   string           `json:"kind"`
			ID     string           `json:"id"`
			Result *BridgeRpcResult `json:"result,omitempty"`
			Error  *BridgeRpcError  `json:"error,omitempty"`
		}{"rpc_resp", f.RpcResp.ID, f.RpcResp.Result, f.RpcResp.Error}
	case "attach_open":
		payload = struct {
			Kind     string      `json:"kind"`
			StreamID string      `json:"stream_id"`
			Local    string      `json:"local"`
			Scope    BridgeScope `json:"scope"`
			Cols     uint16      `json:"cols"`
			Rows     uint16      `json:"rows"`
		}{"attach_open", f.AttachOpen.StreamID, f.AttachOpen.Local, f.AttachOpen.Scope, f.AttachOpen.Cols, f.AttachOpen.Rows}
	case "attach_ready":
		payload = struct {
			Kind                string          `json:"kind"`
			StreamID            string          `json:"stream_id"`
			ResizeNotifications bool            `json:"resize_notifications"`
			Error               *BridgeRpcError `json:"error,omitempty"`
		}{"attach_ready", f.AttachReady.StreamID, f.AttachReady.ResizeNotifications, f.AttachReady.Error}
	case "attach_credit":
		payload = struct {
			Kind     string `json:"kind"`
			StreamID string `json:"stream_id"`
			Bytes    uint32 `json:"bytes"`
		}{"attach_credit", f.AttachCredit.StreamID, f.AttachCredit.Bytes}
	case "attach_close":
		payload = struct {
			Kind     string `json:"kind"`
			StreamID string `json:"stream_id"`
			Reason   string `json:"reason,omitempty"`
		}{"attach_close", f.AttachClose.StreamID, f.AttachClose.Reason}
	case "ping", "pong":
		payload = struct {
			Kind string `json:"kind"`
			TsMs uint64 `json:"ts_ms"`
		}{f.Kind, f.TsMs}
	default:
		return nil, fmt.Errorf("bridge: unknown frame kind %q", f.Kind)
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		return nil, err
	}
	if len(raw) > MaxBridgeWSPayload {
		return nil, errors.New("bridge: encoded frame exceeds 256 KiB cap")
	}
	return raw, nil
}

// ParseBridgeFrame validates strict JSON rules (no duplicates, no floats, no NUL bytes) and decodes one BridgeFrame.
func ParseBridgeFrame(raw []byte) (BridgeFrame, error) {
	if len(raw) == 0 || len(raw) > MaxBridgeWSPayload {
		return BridgeFrame{}, errors.New("bridge: frame empty or over 256 KiB cap")
	}
	if err := ValidateJSON(raw); err != nil {
		return BridgeFrame{}, err
	}
	var head struct {
		Kind string `json:"kind"`
	}
	if err := json.Unmarshal(raw, &head); err != nil {
		return BridgeFrame{}, err
	}
	decodeStrict := func(dst any) error {
		dec := json.NewDecoder(strings.NewReader(string(raw)))
		dec.DisallowUnknownFields()
		return dec.Decode(dst)
	}
	out := BridgeFrame{Kind: head.Kind}
	switch head.Kind {
	case "inventory":
		var body struct {
			Kind      string                `json:"kind"`
			Seq       uint64                `json:"seq"`
			Terminals []NodeTerminalSummary `json:"terminals"`
		}
		if err := decodeStrict(&body); err != nil {
			return BridgeFrame{}, err
		}
		out.Inventory = &TerminalInventoryPush{Seq: body.Seq, Terminals: body.Terminals}
	case "snapshot_req":
		var body struct {
			Kind  string      `json:"kind"`
			ID    string      `json:"id"`
			Local string      `json:"local"`
			Scope BridgeScope `json:"scope"`
		}
		if err := decodeStrict(&body); err != nil {
			return BridgeFrame{}, err
		}
		out.SnapshotReq = &BridgeSnapshotRequest{ID: body.ID, Local: body.Local, Scope: body.Scope}
	case "rpc_req":
		var body struct {
			Kind    string           `json:"kind"`
			ID      string           `json:"id"`
			Local   string           `json:"local"`
			Scope   BridgeScope      `json:"scope"`
			Command BridgeRpcCommand `json:"command"`
		}
		if err := decodeStrict(&body); err != nil {
			return BridgeFrame{}, err
		}
		out.RpcReq = &BridgeRpcRequest{ID: body.ID, Local: body.Local, Scope: body.Scope, Command: body.Command}
	case "attach_open":
		var body struct {
			Kind     string      `json:"kind"`
			StreamID string      `json:"stream_id"`
			Local    string      `json:"local"`
			Scope    BridgeScope `json:"scope"`
			Cols     uint16      `json:"cols"`
			Rows     uint16      `json:"rows"`
		}
		if err := decodeStrict(&body); err != nil {
			return BridgeFrame{}, err
		}
		out.AttachOpen = &BridgeAttachOpen{StreamID: body.StreamID, Local: body.Local, Scope: body.Scope, Cols: body.Cols, Rows: body.Rows}
	case "attach_credit":
		var body struct {
			Kind     string `json:"kind"`
			StreamID string `json:"stream_id"`
			Bytes    uint32 `json:"bytes"`
		}
		if err := decodeStrict(&body); err != nil {
			return BridgeFrame{}, err
		}
		out.AttachCredit = &BridgeAttachCredit{StreamID: body.StreamID, Bytes: body.Bytes}
	case "attach_close":
		var body struct {
			Kind     string `json:"kind"`
			StreamID string `json:"stream_id"`
			Reason   string `json:"reason"`
		}
		if err := decodeStrict(&body); err != nil {
			return BridgeFrame{}, err
		}
		out.AttachClose = &BridgeAttachClose{StreamID: body.StreamID, Reason: body.Reason}
	case "ping", "pong":
		var body struct {
			Kind string  `json:"kind"`
			TsMs *uint64 `json:"ts_ms"`
		}
		if err := decodeStrict(&body); err != nil || body.TsMs == nil {
			return BridgeFrame{}, errors.New("bridge: invalid ping/pong frame")
		}
		out.TsMs = *body.TsMs
	default:
		return BridgeFrame{}, fmt.Errorf("bridge: unexpected inbound frame kind %q", head.Kind)
	}
	if err := out.Validate(); err != nil {
		return BridgeFrame{}, err
	}
	return out, nil
}

// Validate checks bounds and invariants across all BridgeFrame variants.
func (f *BridgeFrame) Validate() error {
	switch f.Kind {
	case "inventory":
		if f.Inventory == nil || len(f.Inventory.Terminals) > MaxTerminalsPerPush {
			return errors.New("bridge: inventory invalid or exceeds cap")
		}
		for i := range f.Inventory.Terminals {
			if err := f.Inventory.Terminals[i].Validate(); err != nil {
				return err
			}
		}
	case "snapshot_req":
		if f.SnapshotReq == nil || !IsSafeStreamID(f.SnapshotReq.ID) || !IsSafeLocalTerminal(f.SnapshotReq.Local) || !f.SnapshotReq.Scope.Valid() {
			return errors.New("bridge: invalid snapshot_req")
		}
	case "snapshot_resp":
		if f.SnapshotResp == nil || !IsSafeStreamID(f.SnapshotResp.ID) || (f.SnapshotResp.Snapshot == nil) == (f.SnapshotResp.Error == nil) {
			return errors.New("bridge: invalid snapshot_resp")
		}
		if f.SnapshotResp.Snapshot != nil {
			return f.SnapshotResp.Snapshot.Validate()
		}
		return f.SnapshotResp.Error.Validate()
	case "rpc_req":
		if f.RpcReq == nil || !IsSafeStreamID(f.RpcReq.ID) || !IsSafeLocalTerminal(f.RpcReq.Local) || !f.RpcReq.Scope.Valid() {
			return errors.New("bridge: invalid rpc_req")
		}
		return f.RpcReq.Command.Validate()
	case "rpc_resp":
		if f.RpcResp == nil || !IsSafeStreamID(f.RpcResp.ID) || (f.RpcResp.Result == nil) == (f.RpcResp.Error == nil) {
			return errors.New("bridge: invalid rpc_resp")
		}
		if f.RpcResp.Error != nil {
			return f.RpcResp.Error.Validate()
		}
	case "attach_open":
		if f.AttachOpen == nil || !IsSafeStreamID(f.AttachOpen.StreamID) || !IsSafeLocalTerminal(f.AttachOpen.Local) || !f.AttachOpen.Scope.Valid() {
			return errors.New("bridge: invalid attach_open")
		}
	case "attach_ready":
		if f.AttachReady == nil || !IsSafeStreamID(f.AttachReady.StreamID) {
			return errors.New("bridge: invalid attach_ready")
		}
		if f.AttachReady.Error != nil {
			return f.AttachReady.Error.Validate()
		}
	case "attach_credit":
		if f.AttachCredit == nil || !IsSafeStreamID(f.AttachCredit.StreamID) || f.AttachCredit.Bytes == 0 {
			return errors.New("bridge: invalid attach_credit")
		}
	case "attach_close":
		if f.AttachClose == nil || !IsSafeStreamID(f.AttachClose.StreamID) || hasNUL(f.AttachClose.Reason) || len(f.AttachClose.Reason) > 256 {
			return errors.New("bridge: invalid attach_close")
		}
	case "ping", "pong":
	default:
		return fmt.Errorf("bridge: unknown frame kind %q", f.Kind)
	}
	return nil
}

// EncodeBridgeBinaryFrame encodes `[ver=1][stream_id_len][stream_id][wire_type][payload]`.
func EncodeBridgeBinaryFrame(streamID string, wireType byte, payload []byte) ([]byte, error) {
	if !IsSafeStreamID(streamID) || wireType > WireResize {
		return nil, errors.New("bridge: invalid binary header")
	}
	if (wireType == WireCredit || wireType == WireResize) && len(payload) != 4 {
		return nil, errors.New("bridge: invalid binary control length")
	}
	total := 3 + len(streamID) + len(payload)
	if total > MaxBridgeWSPayload {
		return nil, errors.New("bridge: binary frame exceeds 256 KiB cap")
	}
	out := make([]byte, total)
	out[0] = BinaryFrameVersion
	out[1] = byte(len(streamID))
	copy(out[2:], streamID)
	out[2+len(streamID)] = wireType
	copy(out[3+len(streamID):], payload)
	return out, nil
}

// DecodeBridgeBinaryFrame parses `[ver=1][stream_id_len][stream_id][wire_type][payload]`.
func DecodeBridgeBinaryFrame(raw []byte) (streamID string, wireType byte, payload []byte, err error) {
	if len(raw) < 4 || len(raw) > MaxBridgeWSPayload {
		return "", 0, nil, errors.New("bridge: binary frame length out of bounds")
	}
	if raw[0] != BinaryFrameVersion {
		return "", 0, nil, errors.New("bridge: unsupported binary frame version")
	}
	idLen := int(raw[1])
	if idLen == 0 || idLen > MaxStreamIDLen || len(raw) < 3+idLen {
		return "", 0, nil, errors.New("bridge: invalid binary stream_id length")
	}
	streamID = string(raw[2 : 2+idLen])
	if !IsSafeStreamID(streamID) {
		return "", 0, nil, errors.New("bridge: unsafe binary stream_id")
	}
	wireType = raw[2+idLen]
	if wireType > WireResize {
		return "", 0, nil, errors.New("bridge: unknown binary wire_type")
	}
	payload = raw[3+idLen:]
	if (wireType == WireCredit || wireType == WireResize) && len(payload) != 4 {
		return "", 0, nil, errors.New("bridge: invalid binary control payload length")
	}
	return streamID, wireType, payload, nil
}

// EncodeHerdrWireFrame formats one 9-byte little-endian herdr-core wire packet.
func EncodeHerdrWireFrame(channel uint32, wireType byte, payload []byte) []byte {
	out := make([]byte, 9+len(payload))
	binary.LittleEndian.PutUint32(out[0:4], channel)
	out[4] = wireType
	binary.LittleEndian.PutUint32(out[5:9], uint32(len(payload)))
	copy(out[9:], payload)
	return out
}

// VerifyUpgradeResponse checks Spawn-Primary-Key, Spawn-Server-Time-Ms, and Spawn-Primary-Sig on HTTP 101 Switching Protocols.
func VerifyUpgradeResponse(primary ed25519.PublicKey, req Envelope, status int, h http.Header) (uint64, error) {
	keys, sigs, times := h.Values(HeaderPrimaryKey), h.Values(HeaderPrimarySig), h.Values(HeaderServerTimeMs)
	if len(keys) != 1 || len(sigs) != 1 || len(times) != 1 {
		return 0, errors.New("response: unsigned 101 upgrade (want Spawn-Primary-Key, Spawn-Primary-Sig, Spawn-Server-Time-Ms)")
	}
	if keys[0] != KeyID(primary) {
		return 0, errors.New("response: upgrade signed by a key that is not the pinned primary")
	}
	st, err := ParseDecimal(times[0])
	if err != nil {
		return 0, fmt.Errorf("response: %s: %w", HeaderServerTimeMs, err)
	}
	in := RespInput{status, req.NodeID, req.BootID, req.Seq, st, SHA256Hex(nil)}
	if err := in.Verify(primary, sigs[0]); err != nil {
		return 0, fmt.Errorf("response: %w", err)
	}
	return st, nil
}
