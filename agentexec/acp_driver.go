package agentexec

import (
	"errors"
	"fmt"
	"strings"
	"unicode/utf8"
)

// acpTextMax bounds the buffered assistant text of one ACP turn.
const acpTextMax = 64 << 10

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
		if m["error"] != nil {
			msg := str(child(m, "error"), "message")
			if msg == "" {
				msg = string(raw(m["error"]))
			}
			d.acpFailText = msg
			return "failed", nil
		}
		result := child(m, "result")
		stopReason := str(result, "stopReason")
		text := strings.TrimSpace(d.acpText.String())
		if stopReason != "end_turn" {
			d.acpFailText = fmt.Sprintf("agent turn ended with stopReason %q", stopReason)
			if text != "" {
				d.acpFailText += ": " + text
			}
			return "failed", nil
		}
		// A quota/auth/rate-limit refusal can come back as prose with no tool
		// calls and stopReason end_turn (agy acp exits 0): it is a failure,
		// not a completed turn, so Keep failover sees the refusal.
		if !d.acpTools && text != "" {
			if out, _, _ := classifyKeepError(text, nil); out != "" {
				d.acpFailText = text
				return "failed", nil
			}
		}
		if text != "" {
			// The runtime records the final message in the job log.
			d.emit(TurnItem{Kind: "assistant_message", Text: text})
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
			txt := str(child(u, "content"), "text")
			d.appendACPText(txt)
			d.emit(TurnItem{Kind: "assistant_delta", Text: txt})
		case "agent_thought_chunk":
			d.emit(TurnItem{Kind: "reasoning", Text: str(child(u, "content"), "text")})
		case "tool_call", "tool_call_update":
			d.acpTools = true
			kind := "tool_call"
			if u["status"] == "completed" || u["status"] == "failed" {
				kind = "tool_result"
			}
			d.emit(TurnItem{Kind: kind, CallID: str(u, "toolCallId"), ToolName: str(u, "title"), Payload: raw(u)})
		}
	}
	return "", nil
}

// appendACPText buffers a chunk up to acpTextMax bytes without splitting a
// UTF-8 sequence at the cap.
func (d *streamDriver) appendACPText(s string) {
	if d.acpText.Len() >= acpTextMax {
		return
	}
	if room := acpTextMax - d.acpText.Len(); len(s) > room {
		s = s[:room]
		for !utf8.ValidString(s) { // drop a rune split at the cap (at most 3 bytes)
			s = s[:len(s)-1]
		}
	}
	d.acpText.WriteString(s)
}
