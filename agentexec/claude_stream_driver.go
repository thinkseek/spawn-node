package agentexec

import (
	"crypto/rand"
	"strings"
)

// claudeCodec speaks the Claude Code stream-json wire dialect. Its only
// per-turn state is the text of the steer whose user replay is still
// outstanding.
type claudeCodec struct {
	awaitingSteer string
}

func (c *claudeCodec) needsInit() bool                           { return false }
func (c *claudeCodec) init(*streamDriver, callRPC, object) error { return nil }

func (c *claudeCodec) begin(d *streamDriver, text string) error {
	c.awaitingSteer = ""
	return d.writeUser(text)
}

func (c *claudeCodec) steer(d *streamDriver, sub submission) (bool, error) {
	if err := d.writeUser(sub.Text); err != nil {
		return true, err
	}
	c.awaitingSteer = sub.Text
	d.accept(sub)
	return true, nil
}

func (c *claudeCodec) interrupt(d *streamDriver, sub submission) error {
	c.awaitingSteer = ""
	if err := d.write(object{"type": "control_request", "request_id": rand.Text(), "request": object{"subtype": "interrupt"}}); err != nil {
		return err
	}
	d.accept(sub)
	return nil
}

func (c *claudeCodec) handle(d *streamDriver, m object) (turnOutcome, error) {
	switch str(m, "type") {
	case "stream_event":
		delta := child(child(m, "event"), "delta")
		if text := str(delta, "text"); text != "" {
			d.emit(TurnItem{Kind: "assistant_delta", Text: text})
		}
	case "assistant", "user":
		// Claude may coalesce consecutive input and replay it only after
		// the previous result. The last steer must reach the engine first.
		if m["isReplay"] == true && strings.HasSuffix(str(child(m, "message"), "content"), c.awaitingSteer) {
			c.awaitingSteer = ""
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
		return turnOutcome{status: turnRunning}, d.write(object{"type": "control_response", "response": object{"subtype": "error", "request_id": m["request_id"], "error": "permission unavailable"}})
	case "result":
		if m["is_error"] == true || m["subtype"] != "success" {
			c.awaitingSteer = ""
			return classifyOutcome(claudeResultError(m)), nil
		}
		if c.awaitingSteer != "" {
			return turnOutcome{status: turnRunning}, nil
		}
		return turnOutcome{status: turnCompleted}, nil
	}
	return turnOutcome{status: turnRunning}, nil
}

// writeUser sends a user message on the stream-json wire.
func (d *streamDriver) writeUser(text string) error {
	return d.write(object{"type": "user", "message": object{"role": "user", "content": text}})
}

// claudeResultError extracts the failure detail of a Claude result frame:
// the final result text first, then any structured errors array.
func claudeResultError(m object) string {
	if s := strings.TrimSpace(str(m, "result")); s != "" {
		return s
	}
	if errs, ok := m["errors"].([]any); ok {
		parts := make([]string, 0, len(errs))
		for _, e := range errs {
			switch v := e.(type) {
			case string:
				if strings.TrimSpace(v) != "" {
					parts = append(parts, v)
				}
			case object:
				if msg := str(v, "message"); msg != "" {
					parts = append(parts, msg)
				}
			}
		}
		if s := strings.Join(parts, "; "); s != "" {
			return s
		}
	}
	if sub := str(m, "subtype"); sub != "" && sub != "success" {
		return "claude turn ended with subtype " + sub
	}
	return "claude turn failed"
}
