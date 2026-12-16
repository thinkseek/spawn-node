package agentexec

import (
	"cmp"
	"errors"
	"fmt"
)

func (d *streamDriver) initCodex(rpc callRPC, server object) error {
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

func (d *streamDriver) codex(m object) (string, error) {
	method := str(m, "method")
	if method == "" && fmt.Sprint(m["id"]) == d.promptID {
		id := str(child(child(m, "result"), "turn"), "id")
		if id == "" {
			return "failed", nil
		}
		d.turn = id
		return "", nil
	}
	p := child(m, "params")
	if id := str(p, "threadId"); id != "" && id != d.thread {
		return "", nil
	}
	if m["id"] != nil && method != "" {
		d.emit(TurnItem{Kind: "blocked", Text: method})
		return "", d.write(object{"jsonrpc": "2.0", "id": m["id"], "error": object{"code": -32601, "message": "interactive request unavailable"}})
	}
	if id := str(p, "turnId"); id != "" && id != d.turn {
		return "", nil
	}
	switch method {
	case "turn/started":
		if id := str(child(p, "turn"), "id"); id != "" {
			d.turn = id
		}
	case "turn/completed":
		t := child(p, "turn")
		if t["id"] != d.turn {
			return "", nil
		}
		if t["status"] == "completed" {
			return "completed", nil
		}
		return "failed", nil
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
	return "", nil
}
