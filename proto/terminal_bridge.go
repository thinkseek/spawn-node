package proto

import (
	"crypto/ed25519"
	"crypto/sha1"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
)

const (
	BridgeWSSubprotocol = "spawn-node-bridge.v1"
	HeaderServerTimeMs  = "Spawn-Server-Time-Ms"

	BinaryFrameVersion byte = 1
	WireData           byte = 0
	WireCredit         byte = 1
	WireClose          byte = 2
	WireResize         byte = 3

	MaxTerminalsPerPush = 256
	MaxBridgeWSPayload  = 256 * 1024
	MaxStreamIDLen      = 64
	MaxSnapshotVTBytes  = 192 * 1024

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
	Local       string            `json:"local"`
	Name        *string           `json:"name,omitempty"`
	Origin      TerminalOrigin    `json:"origin"`
	State       TerminalLiveState `json:"state"`
	Cwd         string            `json:"cwd"`
	Title       string            `json:"title"`
	Argv        []string          `json:"argv"`
	Labels      map[string]string `json:"labels"`
	Cols        uint16            `json:"cols"`
	Rows        uint16            `json:"rows"`
	Agent       *string           `json:"agent,omitempty"`
	AgentStatus string            `json:"agent_status"`
	Turn        uint64            `json:"turn"`
	Keep        bool              `json:"keep"`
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
	Turn        uint64            `json:"turn"`
}

type BridgeRpcCommand struct {
	Method         string   `json:"method"`
	Text           string   `json:"text,omitempty"`
	Force          bool     `json:"force,omitempty"`
	OnlyIf         *string  `json:"only_if,omitempty"`
	WaitTimeoutMs  *uint64  `json:"wait_timeout_ms,omitempty"`
	Keys           []string `json:"keys,omitempty"`
	TimeoutMs      *uint64  `json:"timeout_ms,omitempty"`
	AfterTurn      *uint64  `json:"after_turn,omitempty"`
	OutputContains *string  `json:"output_contains,omitempty"`
}

type BridgeRpcResult struct {
	Method   string  `json:"method"`
	Status   *string `json:"status,omitempty"`
	Turn     *uint64 `json:"turn,omitempty"`
	Started  *bool   `json:"started,omitempty"`
	Outcome  string  `json:"outcome,omitempty"`
	Key      *string `json:"key,omitempty"`
	Terminal string  `json:"terminal,omitempty"`
	Ended    *bool   `json:"ended,omitempty"`
	Reason   string  `json:"reason,omitempty"`
	ExitCode *int    `json:"exit_code,omitempty"`
	Signal   *int    `json:"signal,omitempty"`
	From     *string `json:"from,omitempty"`
}

type BridgeRpcError struct {
	Status  uint16 `json:"status"`
	Kind    string `json:"kind"`
	Message string `json:"message"`
}

type BridgeFrame struct {
	Kind                string                `json:"kind"`
	Seq                 *uint64               `json:"seq,omitempty"`
	Terminals           []NodeTerminalSummary `json:"terminals,omitempty"`
	ID                  string                `json:"id,omitempty"`
	Local               string                `json:"local,omitempty"`
	Scope               BridgeScope           `json:"scope,omitempty"`
	Snapshot            *RemoteRawSnapshot    `json:"snapshot,omitempty"`
	Command             *BridgeRpcCommand     `json:"command,omitempty"`
	Result              *BridgeRpcResult      `json:"result,omitempty"`
	Error               *BridgeRpcError       `json:"error,omitempty"`
	StreamID            string                `json:"stream_id,omitempty"`
	Cols                *uint16               `json:"cols,omitempty"`
	Rows                *uint16               `json:"rows,omitempty"`
	ResizeNotifications *bool                 `json:"resize_notifications,omitempty"`
	Bytes               *uint32               `json:"bytes,omitempty"`
	Reason              string                `json:"reason,omitempty"`
	TsMs                *uint64               `json:"ts_ms,omitempty"`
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
		if t.AgentStatus == "" {
			t.AgentStatus = "unknown"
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
