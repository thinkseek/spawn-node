package agentobs

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/thinkseek/spawn-node/proto"
)

// Runtime frames have their own discriminator and result/error shapes. Never
// decode an MCP response into the legacy terminal RPC union.
type TurnCommand struct {
	Type      string `json:"type"`
	SessionID string `json:"session_id"`
	TurnID    string `json:"turn_id,omitempty"`
	MsgID     string `json:"msg_id,omitempty"`
	Text      string `json:"text,omitempty"`
	Reason    string `json:"reason,omitempty"`
	RequestID string `json:"request_id,omitempty"`
	Decision  string `json:"decision,omitempty"`
	Feedback  string `json:"feedback,omitempty"`
	OptionID  string `json:"option_id,omitempty"`
}

// RedactJSON scrubs secret values and sensitive keys from a JSON document
// using the same egress redaction rules as TurnSession.Item.
func RedactJSON(raw json.RawMessage) json.RawMessage {
	return redactMetadataJSON(raw)
}

type TurnAck struct {
	MsgID       string  `json:"msg_id"`
	Disposition string  `json:"disposition"`
	Reason      *string `json:"reason"`
}

type TurnItem struct {
	Kind     string          `json:"kind"`
	Text     string          `json:"text,omitempty"`
	ToolName string          `json:"tool_name,omitempty"`
	CallID   string          `json:"call_id,omitempty"`
	Payload  json.RawMessage `json:"payload,omitempty"`
}

type TurnItemEvent struct {
	TurnID string   `json:"turn_id"`
	Seq    uint64   `json:"seq"`
	TsMs   int64    `json:"ts_ms"`
	Item   TurnItem `json:"item"`
}

type mcpResponse struct {
	TurnCommand
	CallID string          `json:"call_id"`
	OK     bool            `json:"ok"`
	Result json.RawMessage `json:"result"`
	Error  *string         `json:"error"`
}

type TurnSession struct {
	bridge   *TerminalBridge
	id       string
	launch   string
	driver   string
	summary  proto.NodeTerminalSummary
	commands chan TurnCommand
	ready    chan struct{}
	once     sync.Once
	rpcWait  sync.Map // msgID -> chan TurnAck

	ringMu     sync.Mutex
	ring       []string
	ringCallID []string
	ringN      int
}

// turnRingLines is the maximum number of redacted lines retained per direct
// structured session; turnRingBytes bounds their total encoded size.
const (
	turnRingLines = 64
	turnRingBytes = 32 << 10
)

func compactRingLine(raw string, maxBytes int) string {
	for _, part := range strings.Split(raw, "\n") {
		s := strings.Join(strings.Fields(part), " ")
		if s != "" {
			if len(s) > maxBytes {
				return TruncateUTF8(s, maxBytes) + "…"
			}
			return s
		}
	}
	return ""
}

func (b *TerminalBridge) OpenTurnSession(id, launch, driver string, summary proto.NodeTerminalSummary) (*TurnSession, error) {
	s := &TurnSession{bridge: b, id: id, launch: launch, driver: driver, summary: summary,
		commands: make(chan TurnCommand, 16), ready: make(chan struct{})}
	if _, dup := b.sessions.LoadOrStore(id, s); dup {
		return nil, errors.New("duplicate structured session")
	}
	b.RefreshInventory()
	return s, nil
}

// Summary returns the inventory summary the session published.
// appendRing records one redacted, bounded line for direct snapshots. Only
// durable turn items are retained; streaming deltas and reasoning are not.
func (s *TurnSession) appendRing(e TurnItemEvent) {
	switch e.Item.Kind {
	case "tool_call", "tool_result", "assistant_message", "blocked", "failed":
	default:
		return
	}
	var line string
	switch e.Item.Kind {
	case "tool_call", "tool_result":
		body := compactRingLine(e.Item.Text, 160)
		if body == "" {
			body = compactRingLine(e.Item.ToolName, 160)
		}
		if body == "" {
			line = e.Item.Kind
		} else {
			line = e.Item.Kind + ": " + body
		}
	default:
		line = e.Item.Text
		if line == "" {
			line = e.Item.Kind
			if e.Item.ToolName != "" {
				line = e.Item.Kind + ": " + compactRingLine(e.Item.ToolName, 160)
			}
		}
	}
	s.ringMu.Lock()
	defer s.ringMu.Unlock()
	// Deduplicate repeated tool_call updates or redundant tool_result echoes
	// for the same CallID in place instead of printing the command twice.
	if cid := e.Item.CallID; cid != "" && (e.Item.Kind == "tool_call" || e.Item.Kind == "tool_result") {
		for i := len(s.ringCallID) - 1; i >= 0; i-- {
			if s.ringCallID[i] != cid {
				continue
			}
			if e.Item.Kind == "tool_call" && s.ring[i] == line {
				return
			}
			if e.Item.Kind == "tool_result" && e.Item.Text == "" {
				label := compactRingLine(e.Item.ToolName, 160)
				if label == "" {
					label = strings.TrimPrefix(s.ring[i], "tool_call: ")
				}
				updated := "tool_done: " + label
				s.ringN += len(updated) - len(s.ring[i])
				s.ring[i] = updated
				return
			}
			break
		}
	}
	s.ring = append(s.ring, line)
	s.ringCallID = append(s.ringCallID, e.Item.CallID)
	s.ringN += len(line)
	for len(s.ring) > turnRingLines || s.ringN > turnRingBytes {
		old := s.ring[0]
		s.ring = s.ring[1:]
		s.ringCallID = s.ringCallID[1:]
		s.ringN -= len(old)
		if s.ringN < 0 {
			s.ringN = 0
		}
	}
}

// ringText returns the retained lines joined for a raw snapshot.
func (s *TurnSession) ringText() string {
	s.ringMu.Lock()
	defer s.ringMu.Unlock()
	return strings.Join(s.ring, "\n")
}

// SummarySnapshot returns a race-free copy of the session's live inventory summary.
func (s *TurnSession) SummarySnapshot() proto.NodeTerminalSummary {
	s.ringMu.Lock()
	sum := s.summary
	s.ringMu.Unlock()
	return sum
}

// SetPhase updates the live 7-state AgentPhase, compatible legacy agent_status,
// and redacted activity on the session, triggering an inventory push on change.
func (s *TurnSession) SetPhase(phase, activity string) {
	if s == nil || !proto.ValidAgentPhase(phase) {
		return
	}
	status := proto.AgentPhaseCompatStatus(phase)
	var actPtr *string
	if clean := proto.SanitizeActivity(RedactString(proto.StripANSI(activity))); clean != "" {
		actPtr = &clean
	}
	s.ringMu.Lock()
	prevPhase, prevStatus := s.summary.AgentPhase, s.summary.AgentStatus
	prevAct := ""
	if s.summary.CurrentActivity != nil {
		prevAct = *s.summary.CurrentActivity
	}
	nextAct := ""
	if actPtr != nil {
		nextAct = *actPtr
	} else if phase == prevPhase {
		actPtr = s.summary.CurrentActivity
		nextAct = prevAct
	}
	s.summary.AgentPhase = phase
	s.summary.AgentStatus = status
	s.summary.CurrentActivity = actPtr
	changed := phase != prevPhase || status != prevStatus || nextAct != prevAct
	s.ringMu.Unlock()
	if changed && s.bridge != nil {
		s.bridge.RefreshInventory()
	}
}

// Snapshot builds a clean raw snapshot from the ring buffer.
func (s *TurnSession) Snapshot() *proto.RemoteRawSnapshot {
	txt := s.ringText()
	sum := s.SummarySnapshot()
	how := "turn-ring"
	status := sum.AgentStatus
	if status == "" {
		status = "working"
	}
	cols, rows := sum.Cols, sum.Rows
	if cols == 0 {
		cols = 80
	}
	if rows == 0 {
		rows = 24
	}
	return &proto.RemoteRawSnapshot{
		Local:       sum.Local,
		Origin:      sum.Origin,
		State:       proto.TerminalLiveState{State: "live", PID: sum.State.PID},
		Cols:        cols,
		Rows:        rows,
		RawText:     &txt,
		How:         &how,
		Complete:    false,
		Agent:       sum.Agent,
		AgentStatus: status,
		AgentPhase:  sum.AgentPhase,
		Turn:        sum.Turn,
	}
}

// DispatchRPC routes bridge terminal RPCs (terminal.respond, terminal.send,
// terminal.interrupt) directly to a live structured TurnSession and waits for
// its TurnAck.
func (s *TurnSession) DispatchRPC(ctx context.Context, cmd proto.BridgeRpcCommand) (*proto.BridgeRpcResult, *proto.BridgeRpcError) {
	sum := s.SummarySnapshot()
	msgID := "rpc-" + rand.Text()[:16]
	tc := TurnCommand{SessionID: s.id, MsgID: msgID}
	switch cmd.Method {
	case "terminal.respond":
		reqID := strings.TrimSpace(cmd.RequestID)
		dec := strings.TrimSpace(cmd.Decision)
		if reqID == "" || dec == "" || !proto.ValidRuntimeID(reqID) || strings.ContainsRune(dec+cmd.Feedback, 0) {
			return nil, &proto.BridgeRpcError{Status: 400, Kind: "invalid_params", Message: "terminal.respond on structured session requires valid request_id and decision"}
		}
		tc.Type, tc.RequestID, tc.Decision, tc.Feedback = "turn.respond", reqID, dec, cmd.Feedback
	case "terminal.send":
		if strings.TrimSpace(cmd.Text) == "" || strings.ContainsRune(cmd.Text, 0) {
			return nil, &proto.BridgeRpcError{Status: 400, Kind: "invalid_params", Message: "terminal.send requires non-empty text without NUL"}
		}
		tc.Type, tc.Text = "turn.steer", cmd.Text
	case "terminal.interrupt":
		tc.Type, tc.Reason = "turn.interrupt", "interrupted from bridge"
	default:
		return nil, &proto.BridgeRpcError{Status: 409, Kind: "unsupported_method", Message: "structured session supports terminal.send, terminal.interrupt, and terminal.respond"}
	}
	ch := make(chan TurnAck, 1)
	s.rpcWait.Store(msgID, ch)
	defer s.rpcWait.Delete(msgID)
	select {
	case s.commands <- tc:
	default:
		return nil, &proto.BridgeRpcError{Status: 503, Kind: "busy", Message: "structured session command queue full"}
	}
	waitCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	select {
	case ack := <-ch:
		if ack.Disposition == "rejected" {
			msg := "command rejected"
			if ack.Reason != nil && strings.TrimSpace(*ack.Reason) != "" {
				msg = *ack.Reason
			}
			return nil, &proto.BridgeRpcError{Status: 409, Kind: "rejected", Message: msg}
		}
		return &proto.BridgeRpcResult{Method: cmd.Method, Terminal: sum.Local, RequestID: cmd.RequestID, Outcome: ack.Disposition}, nil
	case <-waitCtx.Done():
		return nil, &proto.BridgeRpcError{Status: 504, Kind: "timeout", Message: "timed out waiting for structured session ack"}
	}
}

// sessionByLocal finds an active direct session whose terminal local matches.
func (b *TerminalBridge) sessionByLocal(local string) *TurnSession {
	if b == nil || local == "" {
		return nil
	}
	var found *TurnSession
	b.sessions.Range(func(_, v any) bool {
		s := v.(*TurnSession)
		if s.summary.Local == local {
			found = s
			return false
		}
		return true
	})
	return found
}
func (s *TurnSession) Close() {
	s.bridge.sessions.CompareAndDelete(s.id, s)
	s.bridge.RefreshInventory()
}
func (s *TurnSession) Commands() <-chan TurnCommand { return s.commands }

// The gateway binds a signed lease to its session on inventory. Do not
// submit a prompt (which can immediately invoke MCP) until that frame is out.
func (s *TurnSession) WaitReady(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-s.ready:
		return nil
	}
}
func (s *TurnSession) Item(e TurnItemEvent) error {
	e.Item.Text = TruncateUTF8(RedactString(e.Item.Text), 32000)
	e.Item.ToolName = TruncateUTF8(RedactString(e.Item.ToolName), 256)
	e.Item.CallID = TruncateUTF8(RedactString(e.Item.CallID), 256)
	if e.Item.Payload != nil {
		e.Item.Payload = redactMetadataJSON(e.Item.Payload)
	}
	s.appendRing(e)
	return s.bridge.active.Load().sendJSON(map[string]any{"type": "turn.item", "session_id": s.id, "turn_id": e.TurnID, "seq": e.Seq, "ts_ms": e.TsMs, "item": e.Item})
}

func (s *TurnSession) Ack(a TurnAck) error {
	if ch, ok := s.rpcWait.LoadAndDelete(a.MsgID); ok {
		select {
		case ch.(chan TurnAck) <- a:
		default:
		}
		return nil
	}
	if s.bridge == nil {
		return nil
	}
	return s.bridge.active.Load().ack(s.id, a)
}
func (r *bridgeSession) ack(id string, a TurnAck) error {
	return r.sendJSON(map[string]any{"type": "turn.ack", "session_id": id, "msg_id": a.MsgID, "disposition": a.Disposition, "reason": a.Reason})
}

func (r *bridgeSession) receive(raw []byte) bool {
	var m mcpResponse
	if json.Unmarshal(raw, &m) != nil || m.Type == "" {
		return false
	}
	c := m.TurnCommand
	if !proto.ValidRuntimeID(c.SessionID) {
		return true
	}
	if c.Type == "mcp.response" {
		if ch, ok := r.calls.LoadAndDelete([2]string{m.SessionID, m.CallID}); ok {
			ch.(chan mcpResponse) <- m
		}
		return true
	}
	switch c.Type {
	case "turn.interrupt":
		c.MsgID = c.TurnID
	case "turn.followup", "turn.steer":
	case "turn.respond":
		if !proto.ValidRuntimeID(c.RequestID) || (c.MsgID != "" && !proto.ValidRuntimeID(c.MsgID)) {
			return true
		}
		ackID := c.MsgID
		if ackID == "" {
			ackID = c.RequestID
		}
		reason := "unknown session"
		if (c.TurnID != "" && !proto.ValidRuntimeID(c.TurnID)) ||
			strings.TrimSpace(c.Decision) == "" ||
			strings.ContainsRune(c.Decision+c.Feedback+c.OptionID, 0) {
			reason = "invalid command"
		} else if s, ok := r.b.sessions.Load(c.SessionID); ok {
			select {
			case s.(*TurnSession).commands <- c:
				return true
			default:
				reason = "queue full"
			}
		}
		_ = r.ack(c.SessionID, TurnAck{ackID, "rejected", &reason})
		return true
	default:
		return true
	}
	if !proto.ValidRuntimeID(c.MsgID) {
		return true
	}
	reason := "unknown session"
	if c.Type != "turn.followup" && !proto.ValidRuntimeID(c.TurnID) || strings.ContainsRune(c.Text+c.Reason, 0) || c.Type != "turn.interrupt" && strings.TrimSpace(c.Text) == "" {
		reason = "invalid command"
	} else if s, ok := r.b.sessions.Load(c.SessionID); ok {
		select {
		case s.(*TurnSession).commands <- c:
			return true
		default:
			reason = "queue full"
		}
	}
	_ = r.ack(c.SessionID, TurnAck{c.MsgID, "rejected", &reason})
	return true
}

func (s *TurnSession) Call(ctx context.Context, tool string, args json.RawMessage) (json.RawMessage, error) {
	r := s.bridge.active.Load()
	if current, _ := s.bridge.sessions.Load(s.id); r == nil || current != s {
		return nil, net.ErrClosed
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	key := [2]string{s.id, rand.Text()}
	reply := make(chan mcpResponse, 1)
	r.calls.Store(key, reply)
	defer r.calls.Delete(key)
	if err := r.sendJSON(map[string]any{"type": "mcp.request", "session_id": s.id, "call_id": key[1], "tool": tool, "arguments": args}); err != nil {
		return nil, err
	}
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-r.ctx.Done():
		return nil, net.ErrClosed
	case m := <-reply:
		if !m.OK && m.Error != nil {
			return nil, errors.New(*m.Error)
		}
		if !m.OK || m.Error != nil || len(m.Result) == 0 || string(m.Result) == "null" {
			return nil, errors.New("invalid MCP response")
		}
		return m.Result, nil
	}
}
