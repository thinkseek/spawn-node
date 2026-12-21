package agentexec

import (
	"cmp"
	"errors"
	"fmt"
	"maps"
)

// codexCodec speaks the Codex app-server JSON-RPC dialect.
type codexCodec struct{}

func (c *codexCodec) needsInit() bool { return true }

func (c *codexCodec) init(d *streamDriver, rpc callRPC, server object) error {
	if _, err := rpc("initialize", object{"clientInfo": object{"name": "spawn-node", "version": "1"}}); err != nil {
		return err
	}
	if err := d.write(object{"jsonrpc": "2.0", "method": "initialized"}); err != nil {
		return err
	}
	p := object{"cwd": d.Cwd, "config": object{"mcp_servers": object{"spawn": server}}}
	if d.Model != "" {
		p["model"] = d.Model
	}
	if d.OneShot {
		p["approvalPolicy"] = "never"
		p["sandbox"] = "danger-full-access"
	}
	res, err := rpc("thread/start", p)
	if err != nil {
		return err
	}
	d.thread = str(child(res, "thread"), "id")
	if d.thread == "" {
		return errors.New("missing Codex thread")
	}
	return nil
}

func (c *codexCodec) begin(d *streamDriver, text string) error {
	id, err := d.request("turn/start", object{"threadId": d.thread, "input": textInput(text)})
	d.promptID = id
	return err
}

func (c *codexCodec) steer(d *streamDriver, sub submission) (bool, error) {
	_, err := c.request(d, "turn/steer", object{"threadId": d.thread, "expectedTurnId": d.turn, "input": textInput(sub.Text)}, sub)
	return true, err
}

func (c *codexCodec) interrupt(d *streamDriver, sub submission) error {
	_, err := c.request(d, "turn/interrupt", object{"threadId": d.thread, "turnId": d.turn}, sub)
	return err
}

// request sends a turn-control request and tracks its submission for the
// response matcher. Expired submissions are pruned.
func (c *codexCodec) request(d *streamDriver, method string, params object, sub submission) (string, error) {
	id, err := d.request(method, params)
	if err != nil {
		return id, err
	}
	maps.DeleteFunc(d.pending, func(_ string, v submission) bool { return v.ctx.Err() != nil })
	d.pending[id] = sub
	return id, nil
}

func (c *codexCodec) handle(d *streamDriver, m object) (turnOutcome, error) {
	method := str(m, "method")
	if method == "" && fmt.Sprint(m["id"]) == d.promptID {
		id := str(child(child(m, "result"), "turn"), "id")
		if id == "" {
			return turnOutcome{status: turnFailed, text: "codex turn/start returned no turn id"}, nil
		}
		d.turn = id
		return turnOutcome{status: turnRunning}, nil
	}
	p := child(m, "params")
	if id := str(p, "threadId"); id != "" && id != d.thread {
		return turnOutcome{status: turnRunning}, nil
	}
	if m["id"] != nil && method != "" {
		d.emit(TurnItem{Kind: "blocked", Text: method})
		return turnOutcome{status: turnRunning}, d.write(object{"jsonrpc": "2.0", "id": m["id"], "error": object{"code": -32601, "message": "interactive request unavailable"}})
	}
	if id := str(p, "turnId"); id != "" && id != d.turn {
		return turnOutcome{status: turnRunning}, nil
	}
	switch method {
	case "turn/started":
		if id := str(child(p, "turn"), "id"); id != "" {
			d.turn = id
		}
	case "turn/completed":
		t := child(p, "turn")
		if t["id"] != d.turn {
			return turnOutcome{status: turnRunning}, nil
		}
		if t["status"] == "completed" {
			return turnOutcome{status: turnCompleted}, nil
		}
		msg := str(child(t, "error"), "message")
		if msg == "" {
			msg = str(t, "status")
		}
		if msg == "" {
			msg = "codex turn ended without completion"
		}
		return classifyOutcome(msg), nil
	case "item/agentMessage/delta":
		d.emit(TurnItem{Kind: "assistant_delta", Text: str(p, "delta")})
	case "item/reasoning/summaryTextDelta", "item/reasoning/textDelta":
		d.emit(TurnItem{Kind: "reasoning", Text: str(p, "delta")})
	case "item/started", "item/completed":
		item := child(p, "item")
		switch typ := str(item, "type"); typ {
		case "agentMessage":
			if method == "item/completed" {
				d.emit(TurnItem{Kind: "assistant_message", Text: str(item, "text")})
			}
		case "commandExecution", "mcpToolCall", "dynamicToolCall", "collabAgentToolCall", "fileChange", "webSearch":
			kind := "tool_call"
			if method == "item/completed" {
				kind = "tool_result"
			}
			d.emit(TurnItem{Kind: kind, CallID: str(item, "id"), ToolName: cmp.Or(str(item, "tool"), typ), Payload: raw(item)})
		}
	}
	return turnOutcome{status: turnRunning}, nil
}
