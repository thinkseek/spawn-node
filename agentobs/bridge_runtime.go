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
	bridge             *TerminalBridge
	id, launch, driver string
	commands           chan TurnCommand
	ready              chan struct{}
	once               sync.Once
}

func (b *TerminalBridge) OpenTurnSession(id, launch, driver string) (*TurnSession, error) {
	s := &TurnSession{bridge: b, id: id, launch: launch, driver: driver, commands: make(chan TurnCommand, 16), ready: make(chan struct{})}
	if _, dup := b.sessions.LoadOrStore(id, s); dup {
		return nil, errors.New("duplicate structured session")
	}
	b.RefreshInventory()
	return s, nil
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
	return s.bridge.active.Load().sendJSON(map[string]any{"type": "turn.item", "session_id": s.id, "turn_id": e.TurnID, "seq": e.Seq, "ts_ms": e.TsMs, "item": e.Item})
}

func (s *TurnSession) Ack(a TurnAck) error { return s.bridge.active.Load().ack(s.id, a) }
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
