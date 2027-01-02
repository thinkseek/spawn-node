package proto

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha1"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"unicode"
	"unicode/utf8"
)

const (
	BridgeWSSubprotocol = "spawn-node-bridge.v1"
	HeaderServerTimeMs  = "Spawn-Server-Time-Ms"

	BinaryFrameVersion byte = 1
	WireData           byte = 0
	WireCredit         byte = 1
	WireClose          byte = 2
	WireResize         byte = 3

	MaxTerminalsPerPush       = 256
	MaxBridgeWSPayload        = 256 * 1024
	MaxStreamIDLen            = 64
	MaxSnapshotVTBytes        = 192 * 1024
	MaxScreenPreviewLines     = 8
	MaxScreenPreviewLineChars = 96

	// Bridge attach modes carried by BridgeFrame.Mode on attach_open. An
	// empty Mode is treated as observe so older gateways keep working.
	BridgeAttachModeObserve     = "observe"
	BridgeAttachModeInteractive = "interactive"

	// GuardianRPCLocal is the sentinel BridgeFrame.Local value sent by the
	// gateway for node-scoped guardian.ensure RPCs (lockstep with
	// spawn-node-proto::GUARDIAN_RPC_LOCAL). It is intentionally NOT a valid
	// IsSafeLocalTerminal so non-guardian RPCs still reject it with 400.
	GuardianRPCLocal = "_guardian"

	// MaxBridgeInteractiveDataPayload bounds a single gateway→node WireData
	// frame written into an interactive attach stream.
	MaxBridgeInteractiveDataPayload = 64 * 1024

	// Bridge resize geometry contract for WireResize payloads
	// (u16le cols + u16le rows, exactly 4 bytes).
	BridgeResizeMinCols = 2
	BridgeResizeMaxCols = 500
	BridgeResizeMinRows = 2
	BridgeResizeMaxRows = 200

	wsGUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
)

type BridgeScope string

const (
	BridgeScopeSpawnManagedOnly BridgeScope = "spawn_managed_only"
	BridgeScopeAll              BridgeScope = "all"
)

func isSafeIdent(v string, maxLen int) bool {
	if v == "" || len(v) > maxLen || strings.Contains(v, "..") {
		return false
	}
	for i := 0; i < len(v); i++ {
		b := v[i]
		alnum := (b >= 'A' && b <= 'Z') || (b >= 'a' && b <= 'z') || (b >= '0' && b <= '9')
		if !alnum && (i == 0 || (b != '.' && b != '_' && b != '-')) {
			return false
		}
	}
	return true
}

func IsSafeLocalTerminal(v string) bool { return isSafeIdent(v, 128) }
func IsSafeStreamID(v string) bool      { return isSafeIdent(v, MaxStreamIDLen) }

func ValidRuntimeID(id string) bool {
	return len(id) <= 256 && strings.TrimSpace(id) != "" && strings.IndexFunc(id, unicode.IsControl) < 0
}

type TerminalOrigin struct {
	Kind         string  `json:"kind"` // "spawn_managed" | "external"
	OwnerSession string  `json:"owner_session,omitempty"`
	TerminalName string  `json:"terminal_name,omitempty"`
	Workspace    *string `json:"workspace,omitempty"`
}

type ExitCause struct {
	Kind   string  `json:"kind"` // "code" | "signal" | "lost"
	Code   *int    `json:"code,omitempty"`
	Signal *int    `json:"signal,omitempty"`
	Reason *string `json:"reason,omitempty"`
}

type TerminalLiveState struct {
	State string     `json:"state"` // "live" | "exited"
	PID   *uint32    `json:"pid,omitempty"`
	Cause *ExitCause `json:"cause,omitempty"`
}

// MarshalJSON guarantees live never carries cause and exited never carries pid (deny_unknown_fields).
func (s TerminalLiveState) MarshalJSON() ([]byte, error) {
	if s.State == "exited" {
		c := s.Cause
		if c == nil {
			c = &ExitCause{Kind: "lost"}
		}
		return json.Marshal(struct {
			State string     `json:"state"`
			Cause *ExitCause `json:"cause"`
		}{"exited", c})
	}
	return json.Marshal(struct {
		State string  `json:"state"`
		PID   *uint32 `json:"pid"`
	}{"live", s.PID})
}

type BridgeOscStatus struct {
	State    string `json:"state"`
	Kind     string `json:"kind,omitempty"`
	Progress *uint8 `json:"progress,omitempty"`
	App      string `json:"app,omitempty"`
	Title    string `json:"title,omitempty"`
	Msg      string `json:"msg,omitempty"`
}

type NodeTerminalSummary struct {
	StructuredDriver bool              `json:"structured_driver,omitempty"`
	DriverKind       string            `json:"driver_kind,omitempty"`
	Local            string            `json:"local"`
	Name             *string           `json:"name,omitempty"`
	Origin           TerminalOrigin    `json:"origin"`
	State            TerminalLiveState `json:"state"`
	Cwd              string            `json:"cwd"`
	Title            string            `json:"title"`
	Argv             []string          `json:"argv"`
	Labels           map[string]string `json:"labels"`
	Cols             uint16            `json:"cols"`
	Rows             uint16            `json:"rows"`
	Agent            *string           `json:"agent,omitempty"`
	AgentStatus      string            `json:"agent_status"`
	AgentPhase       string            `json:"agent_phase,omitempty"`
	CurrentActivity  *string           `json:"current_activity,omitempty"`
	ScreenPreview    []string          `json:"screen_preview,omitempty"`
	Turn             uint64            `json:"turn"`
	Keep             bool              `json:"keep"`
}

type RemoteRawSnapshot struct {
	Local       string            `json:"local"`
	Origin      TerminalOrigin    `json:"origin"`
	State       TerminalLiveState `json:"state"`
	Cols        uint16            `json:"cols"`
	Rows        uint16            `json:"rows"`
	Title       *string           `json:"title,omitempty"`
	RawVT       *string           `json:"raw_vt,omitempty"`
	RawText     *string           `json:"raw_text,omitempty"`
	How         *string           `json:"how,omitempty"`
	Complete    bool              `json:"complete"`
	Why         *string           `json:"why,omitempty"`
	OscStatus   *BridgeOscStatus  `json:"osc_status,omitempty"`
	Agent       *string           `json:"agent,omitempty"`
	AgentStatus string            `json:"agent_status"`
	AgentPhase  string            `json:"agent_phase,omitempty"`
	Turn        uint64            `json:"turn"`
	T3JSON      *string           `json:"t3_json,omitempty"`
}

const (
	MaxRespondAnswerItems = 32
	MaxRespondAnswerChars = 4096
	MaxRespondAnswerBytes = MaxRespondAnswerChars * 4
)

// RespondAnswerValue mirrors Rust RespondAnswerValue (untagged string | []string)
// for backwards-compatible single-select and typed multi-select question answers.
type RespondAnswerValue struct {
	single  string
	multi   []string
	isMulti bool
}

func SingleAnswer(s string) RespondAnswerValue { return RespondAnswerValue{single: s} }
func MultiAnswer(xs []string) RespondAnswerValue {
	cp := make([]string, len(xs))
	copy(cp, xs)
	return RespondAnswerValue{multi: cp, isMulti: true}
}

func (v RespondAnswerValue) IsMulti() bool   { return v.isMulti }
func (v RespondAnswerValue) Single() string  { return v.single }
func (v RespondAnswerValue) Multi() []string { return v.multi }
func (v RespondAnswerValue) WireValue() any {
	if v.isMulti {
		if v.multi == nil {
			return []string{}
		}
		return v.multi
	}
	return v.single
}

func (v RespondAnswerValue) Valid() bool {
	if !v.isMulti {
		return !strings.ContainsRune(v.single, 0) &&
			len(v.single) <= MaxRespondAnswerBytes &&
			utf8.RuneCountInString(v.single) <= MaxRespondAnswerChars
	}
	if len(v.multi) > MaxRespondAnswerItems {
		return false
	}
	totalBytes, totalRunes := 0, 0
	for _, s := range v.multi {
		if strings.ContainsRune(s, 0) {
			return false
		}
		totalBytes += len(s)
		totalRunes += utf8.RuneCountInString(s)
		if totalBytes > MaxRespondAnswerBytes || totalRunes > MaxRespondAnswerChars {
			return false
		}
	}
	return true
}

func (v RespondAnswerValue) MarshalJSON() ([]byte, error) {
	if v.isMulti {
		if v.multi == nil {
			return []byte("[]"), nil
		}
		return json.Marshal(v.multi)
	}
	return json.Marshal(v.single)
}

func (v *RespondAnswerValue) UnmarshalJSON(data []byte) error {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 {
		return errors.New("empty answer value")
	}
	switch trimmed[0] {
	case '"':
		var s string
		if err := json.Unmarshal(trimmed, &s); err != nil {
			return err
		}
		*v = RespondAnswerValue{single: s}
		return nil
	case '[':
		var xs []string
		if err := json.Unmarshal(trimmed, &xs); err != nil {
			return err
		}
		if xs == nil {
			xs = []string{}
		}
		*v = RespondAnswerValue{multi: xs, isMulti: true}
		return nil
	default:
		return errors.New("answer value must be a JSON string or array of strings")
	}
}

func ValidateRespondAnswers(answers map[string]RespondAnswerValue) error {
	for k, v := range answers {
		if k == "" || strings.ContainsRune(k, 0) || len(k) > 256 {
			return fmt.Errorf("invalid answer key %q", k)
		}
		if !v.Valid() {
			return fmt.Errorf("answer %q exceeds bounds or contains NUL", k)
		}
	}
	return nil
}

// ValidAgentPhase reports whether phase is one of the closed 7-state AgentPhase wire values.
func ValidAgentPhase(phase string) bool {
	switch phase {
	case "working", "waiting_input", "waiting_approval", "rate_limited", "idle", "error", "unknown":
		return true
	default:
		return false
	}
}

// AgentPhaseCompatStatus maps the closed 7-state AgentPhase to legacy 4-state agent_status.
func AgentPhaseCompatStatus(phase string) string {
	switch phase {
	case "working":
		return "working"
	case "waiting_input", "waiting_approval", "rate_limited", "error":
		return "blocked"
	case "idle":
		return "idle"
	default:
		return "unknown"
	}
}

type BridgeRpcCommand struct {
	Method         string                        `json:"method"`
	Text           string                        `json:"text,omitempty"`
	Force          bool                          `json:"force,omitempty"`
	OnlyIf         *string                       `json:"only_if,omitempty"`
	WaitTimeoutMs  *uint64                       `json:"wait_timeout_ms,omitempty"`
	Keys           []string                      `json:"keys,omitempty"`
	TimeoutMs      *uint64                       `json:"timeout_ms,omitempty"`
	AfterTurn      *uint64                       `json:"after_turn,omitempty"`
	OutputContains *string                       `json:"output_contains,omitempty"`
	RequestID      string                        `json:"request_id,omitempty"`
	Decision       string                        `json:"decision,omitempty"`
	Feedback       string                        `json:"feedback,omitempty"`
	Answers        map[string]RespondAnswerValue `json:"answers,omitempty"`
}

type BridgeRpcResult struct {
	Method         string  `json:"method"`
	Status         *string `json:"status,omitempty"`
	Turn           *uint64 `json:"turn,omitempty"`
	Started        *bool   `json:"started,omitempty"`
	Outcome        string  `json:"outcome,omitempty"`
	Key            *string `json:"key,omitempty"`
	Terminal       string  `json:"terminal,omitempty"`
	Ended          *bool   `json:"ended,omitempty"`
	Reason         string  `json:"reason,omitempty"`
	ExitCode       *int    `json:"exit_code,omitempty"`
	Signal         *int    `json:"signal,omitempty"`
	From           *string `json:"from,omitempty"`
	RequestID      string  `json:"request_id,omitempty"`
	Engine         string  `json:"engine,omitempty"`
	Model          string  `json:"model,omitempty"`
	Fallback       bool    `json:"fallback,omitempty"`
	FallbackReason string  `json:"fallback_reason,omitempty"`
}

type BridgeRpcError struct {
	Status  uint16 `json:"status"`
	Kind    string `json:"kind"`
	Message string `json:"message"`
}

type BridgeFrame struct {
	Kind      string                `json:"kind"`
	Seq       *uint64               `json:"seq,omitempty"`
	Terminals []NodeTerminalSummary `json:"terminals,omitempty"`
	ID        string                `json:"id,omitempty"`
	Local     string                `json:"local,omitempty"`
	Scope     BridgeScope           `json:"scope,omitempty"`
	// Mode is the optional attach mode for attach_open frames:
	// "observe" (default when empty) or "interactive". Any other value is
	// rejected with HTTP 400 invalid_params by the node session.
	Mode                string             `json:"mode,omitempty"`
	Snapshot            *RemoteRawSnapshot `json:"snapshot,omitempty"`
	Command             *BridgeRpcCommand  `json:"command,omitempty"`
	Result              *BridgeRpcResult   `json:"result,omitempty"`
	Error               *BridgeRpcError    `json:"error,omitempty"`
	StreamID            string             `json:"stream_id,omitempty"`
	Cols                *uint16            `json:"cols,omitempty"`
	Rows                *uint16            `json:"rows,omitempty"`
	ResizeNotifications *bool              `json:"resize_notifications,omitempty"`
	Bytes               *uint32            `json:"bytes,omitempty"`
	Reason              string             `json:"reason,omitempty"`
	TsMs                *uint64            `json:"ts_ms,omitempty"`
}

func EncodeInventoryFrame(seq uint64, terminals []NodeTerminalSummary) ([]byte, error) {
	if len(terminals) > MaxTerminalsPerPush {
		return nil, fmt.Errorf("inventory exceeds %d terminals", MaxTerminalsPerPush)
	}
	norm := make([]NodeTerminalSummary, len(terminals))
	for i, t := range terminals {
		if t.Argv == nil {
			t.Argv = []string{}
		}
		if t.Labels == nil {
			t.Labels = map[string]string{}
		}
		if t.AgentPhase != "" && !ValidAgentPhase(t.AgentPhase) {
			t.AgentPhase = ""
		}
		if t.AgentStatus == "" {
			if t.AgentPhase != "" {
				t.AgentStatus = AgentPhaseCompatStatus(t.AgentPhase)
			} else {
				t.AgentStatus = "unknown"
			}
		}
		if t.CurrentActivity != nil {
			clean := SanitizeActivity(*t.CurrentActivity)
			if clean == "" {
				t.CurrentActivity = nil
			} else {
				t.CurrentActivity = &clean
			}
		}
		if len(t.ScreenPreview) > 0 {
			t.ScreenPreview = SanitizeScreenPreviewLines(t.ScreenPreview)
		} else {
			t.ScreenPreview = nil
		}
		norm[i] = t
	}
	return json.Marshal(struct {
		Kind      string                `json:"kind"`
		Seq       uint64                `json:"seq"`
		Terminals []NodeTerminalSummary `json:"terminals"`
	}{"inventory", seq, norm})
}

func EncodeBridgeBinaryFrame(streamID string, wireType byte, payload []byte) ([]byte, error) {
	if !IsSafeStreamID(streamID) || wireType > WireResize {
		return nil, errors.New("bridge binary frame: invalid stream_id or wire_type")
	}
	total := 3 + len(streamID) + len(payload)
	if total > MaxBridgeWSPayload {
		return nil, fmt.Errorf("bridge binary frame exceeds %d bytes", MaxBridgeWSPayload)
	}
	out := make([]byte, total)
	out[0], out[1] = BinaryFrameVersion, byte(len(streamID))
	copy(out[2:], streamID)
	out[2+len(streamID)] = wireType
	copy(out[3+len(streamID):], payload)
	return out, nil
}

func DecodeBridgeBinaryFrame(frame []byte) (string, byte, []byte, error) {
	if len(frame) < 4 || len(frame) > MaxBridgeWSPayload || frame[0] != BinaryFrameVersion {
		return "", 0, nil, errors.New("bridge binary frame: invalid header or length")
	}
	idLen := int(frame[1])
	if idLen == 0 || idLen > MaxStreamIDLen || len(frame) < 3+idLen {
		return "", 0, nil, errors.New("bridge binary frame: invalid stream_id length")
	}
	sid, wt := string(frame[2:2+idLen]), frame[2+idLen]
	if !IsSafeStreamID(sid) || wt > WireResize {
		return "", 0, nil, errors.New("bridge binary frame: invalid stream_id or wire_type")
	}
	return sid, wt, frame[3+idLen:], nil
}

// NormalizeBridgeAttachMode validates the optional attach_open Mode field.
// An empty mode (frames from older gateways) normalizes to observe, which
// keeps the protocol 100% backward compatible. A non-empty mode other than
// "observe" or "interactive" is an invalid request.
func NormalizeBridgeAttachMode(mode string) (string, error) {
	switch mode {
	case "":
		return BridgeAttachModeObserve, nil
	case BridgeAttachModeObserve, BridgeAttachModeInteractive:
		return mode, nil
	default:
		return "", fmt.Errorf("bridge attach mode %q invalid: only %q or %q are allowed",
			mode, BridgeAttachModeObserve, BridgeAttachModeInteractive)
	}
}

// IsInteractiveAttachMode reports whether a normalized or raw Mode value
// requests a bidirectional interactive attach. Only the exact
// "interactive" value qualifies; everything else (including empty) is
// fail-closed observe.
func IsInteractiveAttachMode(mode string) bool {
	return mode == BridgeAttachModeInteractive
}

// EncodeBridgeResizePayload encodes a WireResize payload as exactly four
// bytes: u16le columns followed by u16le rows.
func EncodeBridgeResizePayload(cols, rows uint16) [4]byte {
	var p [4]byte
	binary.LittleEndian.PutUint16(p[0:2], cols)
	binary.LittleEndian.PutUint16(p[2:4], rows)
	return p
}

// DecodeBridgeResizePayload decodes a WireResize payload. ok is false unless
// the payload is exactly the 4-byte u16le cols+rows frame.
func DecodeBridgeResizePayload(payload []byte) (cols, rows uint16, ok bool) {
	if len(payload) != 4 {
		return 0, 0, false
	}
	return binary.LittleEndian.Uint16(payload[0:2]), binary.LittleEndian.Uint16(payload[2:4]), true
}

// ValidBridgeResizeSize enforces the bridge resize geometry contract.
func ValidBridgeResizeSize(cols, rows uint16) bool {
	return cols >= BridgeResizeMinCols && cols <= BridgeResizeMaxCols &&
		rows >= BridgeResizeMinRows && rows <= BridgeResizeMaxRows
}

func WSAcceptKey(secWebSocketKey string) string {
	sum := sha1.Sum([]byte(secWebSocketKey + wsGUID))
	return base64.StdEncoding.EncodeToString(sum[:])
}

func VerifyBridgeUpgrade(primary ed25519.PublicKey, req Envelope, status int, h http.Header, secWebSocketKey string) (uint64, error) {
	if status != http.StatusSwitchingProtocols || !strings.EqualFold(h.Get("Upgrade"), "websocket") ||
		!headerHasToken(h.Values("Connection"), "upgrade") ||
		h.Get("Sec-WebSocket-Accept") != WSAcceptKey(secWebSocketKey) ||
		h.Get("Sec-WebSocket-Protocol") != BridgeWSSubprotocol {
		return 0, fmt.Errorf("bridge upgrade failed (status %d)", status)
	}
	keys, sigs, tsVals := h.Values(HeaderPrimaryKey), h.Values(HeaderPrimarySig), h.Values(HeaderServerTimeMs)
	if len(keys) != 1 || len(sigs) != 1 || len(tsVals) != 1 || keys[0] != KeyID(primary) {
		return 0, errors.New("bridge upgrade: missing or mismatched signer headers")
	}
	st, err := ParseDecimal(tsVals[0])
	if err != nil {
		return 0, fmt.Errorf("bridge upgrade: %s: %w", HeaderServerTimeMs, err)
	}
	if err := (RespInput{http.StatusSwitchingProtocols, req.NodeID, req.BootID, req.Seq, st, EmptySHA256Hex}).Verify(primary, sigs[0]); err != nil {
		return 0, fmt.Errorf("bridge upgrade: signature: %w", err)
	}
	return st, nil
}

// SanitizeActivity strips ANSI escapes and NUL/control runes, collapses
// whitespace, and clamps to MaxGuardianActivityChars runes. Callers should
// strip ANSI and redact secrets first when input may carry terminal escapes
// inside credential tokens.
func SanitizeActivity(s string) string {
	clean := strings.Join(strings.Fields(strings.Map(func(r rune) rune {
		if r == '\r' || r == '\n' || r == '\t' {
			return ' '
		}
		if r == 0 || unicode.IsControl(r) {
			return -1
		}
		return r
	}, StripANSI(s))), " ")
	n := 0
	for i := range clean {
		if n == MaxGuardianActivityChars {
			return strings.TrimSpace(clean[:i])
		}
		n++
	}
	return clean
}

// SanitizeScreenPreview cleans raw terminal text into at most
// MaxScreenPreviewLines bottommost meaningful lines, each clamped to
// MaxScreenPreviewLineChars runes. Callers should redact secrets first.
func SanitizeScreenPreview(raw string) []string {
	if raw == "" {
		return nil
	}
	return SanitizeScreenPreviewLines(strings.Split(StripANSI(raw), "\n"))
}

// SanitizeScreenPreviewLines normalizes pre-split screen preview lines with
// ANSI/control-rune stripping, divider filtering, bottom-N truncation, and
// per-line rune clamping. Returns nil when no meaningful lines remain.
func SanitizeScreenPreviewLines(lines []string) []string {
	if len(lines) == 0 {
		return nil
	}
	out := make([]string, 0, min(len(lines), MaxScreenPreviewLines))
	for _, entry := range lines {
		for _, seg := range strings.Split(StripANSI(entry), "\n") {
			clean := strings.Map(func(r rune) rune {
				if r == '\t' {
					return ' '
				}
				if r == 0 || unicode.IsControl(r) {
					return -1
				}
				return r
			}, seg)
			clean = strings.TrimRightFunc(clean, unicode.IsSpace)
			if clean == "" || isScreenDividerLine(clean) {
				continue
			}
			clean = strings.TrimRightFunc(clampRunes(clean, MaxScreenPreviewLineChars), unicode.IsSpace)
			if clean == "" || isScreenDividerLine(clean) {
				continue
			}
			out = append(out, clean)
		}
	}
	if len(out) == 0 {
		return nil
	}
	if len(out) > MaxScreenPreviewLines {
		out = append([]string(nil), out[len(out)-MaxScreenPreviewLines:]...)
	}
	return out
}

// StripANSI removes terminal CSI and OSC escape sequences from s.
func StripANSI(s string) string {
	if !strings.ContainsRune(s, '\x1b') {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		if s[i] == 0x1b && i+1 < len(s) {
			switch s[i+1] {
			case '[':
				j := i + 2
				for j < len(s) && s[j] >= 0x30 && s[j] <= 0x3f {
					j++
				}
				for j < len(s) && s[j] >= 0x20 && s[j] <= 0x2f {
					j++
				}
				if j < len(s) && s[j] >= 0x40 && s[j] <= 0x7e {
					i = j
					continue
				}
			case ']':
				j := i + 2
				for j < len(s) && s[j] != 0x07 && s[j] != 0x1b {
					j++
				}
				if j < len(s) && s[j] == 0x07 {
					i = j
					continue
				}
				if j+1 < len(s) && s[j] == 0x1b && s[j+1] == '\\' {
					i = j + 1
					continue
				}
			}
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

func clampRunes(s string, maxRunes int) string {
	if maxRunes <= 0 {
		return ""
	}
	n := 0
	for i := range s {
		if n == maxRunes {
			return s[:i]
		}
		n++
	}
	return s
}

func isScreenDividerLine(s string) bool {
	for _, r := range s {
		if unicode.IsSpace(r) || (r >= '\u2500' && r <= '\u257f') {
			continue
		}
		switch r {
		case '-', '_', '=', '*', '·':
			continue
		default:
			return false
		}
	}
	return true
}

func headerHasToken(vals []string, want string) bool {
	for _, v := range vals {
		for _, tok := range strings.Split(v, ",") {
			if strings.EqualFold(strings.TrimSpace(tok), want) {
				return true
			}
		}
	}
	return false
}
