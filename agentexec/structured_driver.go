package agentexec

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"strings"
	"time"

	"github.com/thinkseek/spawn-node/agentobs"
)

type TurnItemEvent = agentobs.TurnItemEvent
type TurnAck = agentobs.TurnAck
type TurnItem = agentobs.TurnItem

// Stream is the full-duplex stdio of the engine started by jailed agent-wrap.
// Only the signed grant supplies the session identity, never engine output.
type Spec struct {
	Stream                                  net.Conn
	Kind, Prompt, Model, Cwd, Self, Runtime string
	OneShot                                 bool
	slot                                    func(context.Context, bool)
}

type StructuredDriver interface {
	Start(context.Context, Spec) error
	Events() <-chan TurnItemEvent
	Steer(ctx context.Context, msgID, text string) (TurnAck, error)
	FollowUp(ctx context.Context, msgID, text string) (TurnAck, error)
	Interrupt(ctx context.Context, reason string) error
	Wait() error
	Close() error
}

type object = map[string]any

func str(m object, key string) string   { s, _ := m[key].(string); return s }
func child(m object, key string) object { c, _ := m[key].(object); return c }
func raw(v any) json.RawMessage         { b, _ := json.Marshal(v); return b }
func jsonLines(r io.Reader) *bufio.Scanner {
	scan := bufio.NewScanner(r)
	scan.Buffer(make([]byte, 4096), 4<<20)
	return scan
}

type submission struct {
	agentobs.TurnCommand
	ctx   context.Context
	reply chan TurnAck
}

// The loop exclusively owns the turn, FIFO and engine request ids. In
// particular a stale steer can never be applied to a queued successor.
type streamDriver struct {
	Spec
	ctx            context.Context
	cancel         context.CancelFunc
	events         chan TurnItemEvent
	commands       chan submission
	done           chan struct{}
	err            error
	thread, turn   string
	parking        bool
	question       string
	awaitingSteer  string
	seq, requestID uint64
	promptID       string
	queue          []string
	receipts       map[string]TurnAck
	pending        map[string]submission
	// ACP turn accumulation: the buffered assistant text, whether the turn
	// made any tool call, and the terminal failure text for a turn the engine
	// ended without a JSON-RPC error (a non-end_turn stop or a quota refusal
	// disguised as end_turn). Reset at every begin.
	acpText     strings.Builder
	acpTools    bool
	acpFailText string
}

var _ StructuredDriver = (*streamDriver)(nil)

func (d *streamDriver) Start(ctx context.Context, s Spec) error {
	if d.ctx != nil {
		return errors.New("driver already started")
	}
	if s.Stream == nil || s.OneShot && s.Prompt == "" {
		return errors.New("missing engine stream or initial prompt")
	}
	*d = streamDriver{Spec: s, events: make(chan TurnItemEvent, 32), commands: make(chan submission),
		done: make(chan struct{}), receipts: make(map[string]TurnAck), pending: make(map[string]submission)}
	d.ctx, d.cancel = context.WithCancel(ctx)
	go func() {
		defer close(d.done)
		defer close(d.events)
		defer d.cancel()
		defer d.Stream.Close()
		d.err = d.run()
		if d.err != nil && d.ctx.Err() == nil {
			if d.turn == "" {
				d.seq, d.turn = 0, rand.Text()
			}
			d.emit(TurnItem{Kind: "failed", Text: d.err.Error()})
		}
	}()
	return nil
}
func (d *streamDriver) Events() <-chan TurnItemEvent { return d.events }
func (d *streamDriver) Wait() error                  { <-d.done; return d.err }
func (d *streamDriver) Close() error {
	if d.cancel != nil {
		d.cancel()
	}
	return nil
}
func (d *streamDriver) Steer(ctx context.Context, id, text string) (TurnAck, error) {
	return d.submit(ctx, agentobs.TurnCommand{Type: "turn.steer", MsgID: id, Text: text})
}
func (d *streamDriver) FollowUp(ctx context.Context, id, text string) (TurnAck, error) {
	return d.submit(ctx, agentobs.TurnCommand{Type: "turn.followup", MsgID: id, Text: text})
}
func (d *streamDriver) Interrupt(ctx context.Context, reason string) error {
	a, err := d.submit(ctx, agentobs.TurnCommand{Type: "turn.interrupt", Reason: reason})
	if err == nil && a.Reason != nil {
		return errors.New(*a.Reason)
	}
	return err
}
func (d *streamDriver) submit(ctx context.Context, c agentobs.TurnCommand) (TurnAck, error) {
	req := submission{c, ctx, make(chan TurnAck, 1)}
	select {
	case <-ctx.Done():
		return TurnAck{}, ctx.Err()
	case <-d.done:
		return TurnAck{}, net.ErrClosed
	case d.commands <- req:
	}
	select {
	case <-ctx.Done():
		return TurnAck{}, ctx.Err()
	case a := <-req.reply:
		return a, nil
	case <-d.done:
		select {
		case a := <-req.reply:
			return a, nil
		default:
			return TurnAck{}, net.ErrClosed
		}
	}
}
func (d *streamDriver) ack(c submission, disposition, reason string) {
	a := TurnAck{MsgID: c.MsgID, Disposition: disposition}
	if reason != "" {
		a.Reason = &reason
	}
	if len(d.receipts) >= 1024 {
		clear(d.receipts)
	}
	d.receipts[c.MsgID] = a
	c.reply <- a
}
func (d *streamDriver) write(v object) error {
	_ = d.Stream.SetWriteDeadline(time.Now().Add(5 * time.Second))
	return json.NewEncoder(d.Stream).Encode(v)
}
func (d *streamDriver) request(method string, params object) (string, error) {
	d.requestID++
	return fmt.Sprint(d.requestID), d.write(object{"jsonrpc": "2.0", "id": d.requestID, "method": method, "params": params})
}
func (d *streamDriver) emit(item TurnItem) {
	if d.turn == "" {
		return
	}
	d.seq++
	select {
	case d.events <- TurnItemEvent{TurnID: d.turn, Seq: d.seq, TsMs: time.Now().UnixMilli(), Item: item}:
	case <-d.ctx.Done():
	}
}
func (d *streamDriver) begin(text string) error {
	if d.parking && d.slot != nil {
		d.slot(d.ctx, false)
	}
	d.parking = false
	if d.ctx.Err() != nil {
		return d.ctx.Err()
	}
	d.seq, d.turn = 0, rand.Text()
	d.acpText.Reset()
	d.acpTools, d.acpFailText = false, ""
	if d.Kind == "claude_stream" {
		return d.user(text)
	}
	method, params := "turn/start", object{"threadId": d.thread, "input": textInput(text)}
	if d.Kind == "acp" {
		method, params = "session/prompt", object{"sessionId": d.thread, "prompt": textInput(text)}
	}
	var err error
	d.promptID, err = d.request(method, params)
	return err
}
func textInput(text string) []object { return []object{{"type": "text", "text": text}} }
func (d *streamDriver) command(c submission) error {
	if c.ctx.Err() != nil {
		return nil
	}
	if c.Type == "terminal" {
		c.Type = "turn.steer"
		if d.turn == "" {
			c.Type = "turn.followup"
		}
	}
	if c.Type == "turn.interrupt" && c.MsgID == "" {
		c.MsgID = d.turn
	}
	if a, ok := d.receipts[c.MsgID]; ok {
		c.reply <- a
		return nil
	}
	if c.Type != "turn.followup" && (d.turn == "" || c.TurnID != "" && c.TurnID != d.turn) {
		d.ack(c, "rejected", "turn is not active")
		return nil
	}
	if c.Type == "park" {
		d.parking, d.question = true, c.Text
	}
	if c.Type == "turn.followup" || c.Type == "turn.steer" && (d.Kind == "acp" || d.parking) {
		if len(d.queue) >= 32 {
			d.ack(c, "rejected", "queue full")
			return nil
		}
		d.ack(c, "queued", "")
		if d.turn == "" {
			return d.begin(c.Text)
		}
		d.queue = append(d.queue, c.Text)
		return nil
	}
	steer := c.Type == "turn.steer"
	var err error
	switch d.Kind {
	case "codex_appserver":
		method, params := "turn/interrupt", object{"threadId": d.thread, "turnId": d.turn}
		if steer {
			method, params = "turn/steer", object{"threadId": d.thread, "expectedTurnId": d.turn, "input": textInput(c.Text)}
		}
		id, err := d.request(method, params)
		maps.DeleteFunc(d.pending, func(_ string, v submission) bool { return v.ctx.Err() != nil })
		d.pending[id] = c
		return err
	case "acp":
		err = d.write(object{"jsonrpc": "2.0", "method": "session/cancel", "params": object{"sessionId": d.thread}})
	case "claude_stream":
		if steer {
			err = d.user(c.Text)
			d.awaitingSteer = c.Text
		} else {
			d.awaitingSteer = ""
			err = d.write(object{"type": "control_request", "request_id": rand.Text(), "request": object{"subtype": "interrupt"}})
		}
	}
	if err == nil {
		d.accept(c)
	}
	return err
}
func (d *streamDriver) accept(c submission) {
	if c.Type == "turn.steer" {
		d.ack(c, "steered", "")
	} else {
		d.ack(c, "interrupted", "")
	}
}

func (d *streamDriver) run() error {
	defer context.AfterFunc(d.ctx, func() { d.Stream.Close() })()
	scan := jsonLines(d.Stream)
	d.Stream.SetReadDeadline(time.Now().Add(30 * time.Second))
	parse := map[string]func(object) (string, error){"claude_stream": d.claude, "acp": d.acp, "codex_appserver": d.codex}[d.Kind]
	if parse == nil {
		return errors.New("unsupported structured driver")
	}
	if d.Kind != "claude_stream" {
		if err := d.initialize(scan); err != nil {
			return err
		}
	}
	d.Stream.SetReadDeadline(time.Time{})
	if d.Prompt != "" {
		if err := d.begin(d.Prompt); err != nil {
			return err
		}
	}
	lines := make(chan object)
	go func() {
		defer close(lines)
		for scan.Scan() {
			var m object
			dec := json.NewDecoder(strings.NewReader(scan.Text()))
			dec.UseNumber()
			if dec.Decode(&m) != nil {
				return
			}
			select {
			case lines <- m:
			case <-d.ctx.Done():
				return
			}
		}
	}()
	for {
		select {
		case <-d.ctx.Done():
			return d.ctx.Err()
		case c := <-d.commands:
			if err := d.command(c); err != nil {
				return err
			}
		case m, ok := <-lines:
			if !ok {
				return errors.New("engine closed or invalid JSON stream")
			}
			id := fmt.Sprint(m["id"])
			if c, ok := d.pending[id]; ok && m["method"] == nil {
				delete(d.pending, id)
				if m["error"] != nil || m["result"] == nil {
					if c.Type == "park" {
						d.parking = false
					}
					d.ack(c, "rejected", "engine refused request")
				} else {
					d.accept(c)
				}
				continue
			}
			end, err := parse(m)
			if err != nil {
				return err
			}
			if end == "" || d.turn == "" {
				continue
			}
			if d.parking {
				d.emit(TurnItem{Kind: "blocked", Text: d.question})
				if d.slot != nil {
					d.slot(d.ctx, true)
				}
			} else {
				item := TurnItem{Kind: end}
				if end == "failed" && d.acpFailText != "" {
					item.Text = d.acpFailText
				}
				d.emit(item)
			}
			d.turn = ""
			if len(d.queue) > 0 {
				text := d.queue[0]
				d.queue = d.queue[1:]
				if err := d.begin(text); err != nil {
					return err
				}
			} else if d.OneShot && !d.parking {
				// Signal EOF on stdin but keep draining trailing notifications.
				// Closing both halves can fail agent-wrap's stdout copy.
				if c, ok := d.Stream.(*net.UnixConn); ok {
					c.CloseWrite()
					c.SetReadDeadline(time.Now().Add(5 * time.Second))
					for range lines {
					}
				}
				return nil
			}
		}
	}
}

func (d *streamDriver) initialize(scan *bufio.Scanner) error {
	rpc := func(method string, params object) (object, error) {
		id, err := d.request(method, params)
		if err != nil {
			return nil, err
		}
		for scan.Scan() {
			var m object
			if json.Unmarshal(scan.Bytes(), &m) != nil || m["method"] != nil || fmt.Sprint(m["id"]) != id {
				continue
			}
			if res := child(m, "result"); res != nil {
				return res, nil
			}
			break
		}
		return nil, fmt.Errorf("engine rejected %s", method)
	}
	server := object{"command": d.Self, "args": []string{"agent-mcp", d.Runtime}}
	if d.Kind == "acp" {
		return d.initACP(rpc, server)
	}
	return d.initCodex(rpc, server)
}
