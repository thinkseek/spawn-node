package agentexec

import "strings"

func (d *streamDriver) user(text string) error {
	return d.write(object{"type": "user", "message": object{"role": "user", "content": text}})
}

func (d *streamDriver) claude(m object) (string, error) {
	switch str(m, "type") {
	case "stream_event":
		delta := child(child(m, "event"), "delta")
		if text := str(delta, "text"); text != "" {
			d.emit(TurnItem{Kind: "assistant_delta", Text: text})
		}
	case "assistant", "user":
		// Claude may coalesce consecutive input and replay it only after
		// the previous result. The last steer must reach the engine first.
		if m["isReplay"] == true && strings.HasSuffix(str(child(m, "message"), "content"), d.awaitingSteer) {
			d.awaitingSteer = ""
		}
		blocks, _ := child(m, "message")["content"].([]any)
		for _, v := range blocks {
			b, _ := v.(object)
			switch str(b, "type") {
			case "text":
				if m["type"] == "assistant" {
					d.emit(TurnItem{Kind: "assistant_message", Text: str(b, "text")})
				}
			case "thinking":
				d.emit(TurnItem{Kind: "reasoning", Text: str(b, "thinking")})
			case "tool_use":
				d.emit(TurnItem{Kind: "tool_call", ToolName: str(b, "name"), CallID: str(b, "id"), Payload: raw(b["input"])})
			case "tool_result":
				d.emit(TurnItem{Kind: "tool_result", CallID: str(b, "tool_use_id"), Payload: raw(b)})
			}
		}
	case "control_request":
		req := child(m, "request")
		d.emit(TurnItem{Kind: "blocked", Text: str(req, "subtype"), ToolName: str(req, "tool_name")})
		return "", d.write(object{"type": "control_response", "response": object{"subtype": "error", "request_id": m["request_id"], "error": "permission unavailable"}})
	case "result":
		if m["is_error"] == true || m["subtype"] != "success" {
			d.awaitingSteer = ""
			return "failed", nil
		}
		if d.awaitingSteer != "" {
			return "", nil
		}
		return "completed", nil
	}
	return "", nil
}
