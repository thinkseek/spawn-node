package agentexec

import (
	"errors"
	"fmt"
)

type callRPC func(string, object) (object, error)

func (d *streamDriver) initACP(rpc callRPC, server object) error {
	res, err := rpc("initialize", object{"protocolVersion": 1, "clientCapabilities": object{}})
	if err != nil {
		return err
	}
	if res["protocolVersion"] != float64(1) {
		return errors.New("unsupported ACP version")
	}
	server["name"] = "spawn"
	server["env"] = []object{}
	res, err = rpc("session/new", object{"cwd": d.Cwd, "mcpServers": []object{server}})
	if err != nil {
		return err
	}
	d.thread = str(res, "sessionId")
	if d.thread == "" {
		return errors.New("missing ACP session")
	}
	if d.Model != "" {
		_, err = rpc("session/set_model", object{"sessionId": d.thread, "modelId": d.Model})
	}
	return err
}

func (d *streamDriver) acp(m object) (string, error) {
	if m["method"] == nil && fmt.Sprint(m["id"]) == d.promptID {
		if m["error"] != nil || child(m, "result")["stopReason"] != "end_turn" {
			return "failed", nil
		}
		return "completed", nil
	}
	p := child(m, "params")
	if str(p, "sessionId") != d.thread {
		return "", nil
	}
	switch str(m, "method") {
	case "session/request_permission":
		d.emit(TurnItem{Kind: "blocked", Text: str(child(p, "toolCall"), "title")})
		return "", d.write(object{"jsonrpc": "2.0", "id": m["id"], "result": object{"outcome": object{"outcome": "cancelled"}}})
	case "session/update":
		u := child(p, "update")
		switch str(u, "sessionUpdate") {
		case "agent_message_chunk":
			d.emit(TurnItem{Kind: "assistant_delta", Text: str(child(u, "content"), "text")})
		case "agent_thought_chunk":
			d.emit(TurnItem{Kind: "reasoning", Text: str(child(u, "content"), "text")})
		case "tool_call", "tool_call_update":
			kind := "tool_call"
			if u["status"] == "completed" || u["status"] == "failed" {
				kind = "tool_result"
			}
			d.emit(TurnItem{Kind: kind, CallID: str(u, "toolCallId"), ToolName: str(u, "title"), Payload: raw(u)})
		}
	}
	return "", nil
}
