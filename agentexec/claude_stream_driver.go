package agentexec

import (
	"cmp"
	"crypto/rand"
	"fmt"
	"strings"

	"github.com/thinkseek/spawn-node/agentobs"
)

// claudeCodec speaks the Claude Code stream-json wire dialect. Its only
// per-turn state is the text of the steer whose user replay is still
// outstanding.
type claudeCodec struct {
	awaitingSteer string
	delta         strings.Builder
}

func (c *claudeCodec) partialReport() string { return c.delta.String() }

func (c *claudeCodec) needsInit() bool                           { return false }
func (c *claudeCodec) init(*streamDriver, callRPC, object) error { return nil }

func (c *claudeCodec) begin(d *streamDriver, text string) error {
	c.awaitingSteer = ""
	c.delta.Reset()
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
		ev := child(m, "event")
		if str(ev, "type") == "message_start" {
			c.delta.Reset()
		}
		delta := child(ev, "delta")
		if text := str(delta, "text"); text != "" {
			if dt := str(delta, "type"); dt == "" || dt == "text_delta" {
				appendBoundedUTF8(&c.delta, text, reportBufCap)
			}
			d.emit(TurnItem{Kind: "assistant_delta", Text: text})
		}
	case "assistant", "user":
		// Claude may coalesce consecutive input and replay it only after
		// the previous result. The last steer must reach the engine first.
		msg := child(m, "message")
		if m["isReplay"] == true && strings.HasSuffix(str(msg, "content"), c.awaitingSteer) {
			c.awaitingSteer = ""
		}
		if m["type"] == "assistant" {
			if joined := extractClaudeMessageText(msg); joined != "" {
				d.noteReport(joined)
				c.delta.Reset()
			}
		}
		blocks, _ := msg["content"].([]any)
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
		subtype := str(req, "subtype")
		toolName := str(req, "tool_name")
		reqID := fmt.Sprint(m["request_id"])
		if !d.Attended || subtype != "can_use_tool" || m["request_id"] == nil || reqID == "" {
			d.emit(TurnItem{
				Kind:     "blocked",
				Text:     agentobs.RedactString(subtype),
				ToolName: agentobs.RedactString(toolName),
			})
			return turnOutcome{status: turnRunning}, d.write(object{
				"type": "control_response",
				"response": object{
					"subtype":    "error",
					"request_id": m["request_id"],
					"error":      "permission unavailable",
				},
			})
		}
		rawID := m["request_id"]
		inputVal := req["input"]
		if inputVal == nil {
			inputVal = object{}
		}
		suggestions := req["permission_suggestions"]
		options := []ApprovalOption{
			{Decision: ApprovalAccept, Label: "Allow once"},
			{Decision: ApprovalAcceptForSession, Label: "Allow for session"},
			{Decision: ApprovalDecline, Label: "Deny"},
			{Decision: ApprovalCancel, Label: "Cancel"},
		}
		pa := &pendingApproval{
			requestID: reqID,
			respond: func(resp ApprovalResponse) (string, error) {
				return "", d.write(claudeControlResponse(rawID, inputVal, suggestions, resp))
			},
			cancel: func(reason string) error {
				return d.write(claudeControlResponse(rawID, inputVal, nil, ApprovalResponse{
					RequestID: reqID,
					Decision:  ApprovalCancel,
					Feedback:  reason,
				}))
			},
		}
		d.emitApprovalPending(pa, ApprovalPendingPayload{
			Method:   subtype,
			ToolName: toolName,
			Summary:  claudeApprovalSummary(toolName, req),
			Input:    raw(inputVal),
			Options:  options,
		})
		return turnOutcome{status: turnRunning}, nil
	case "result":
		if m["is_error"] == true || m["subtype"] != "success" {
			c.awaitingSteer = ""
			return classifyOutcome(claudeResultError(m)), nil
		}
		if res := strings.TrimSpace(str(m, "result")); res != "" {
			d.noteReport(res)
			c.delta.Reset()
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

func claudeControlResponse(rawID, inputVal, suggestions any, resp ApprovalResponse) object {
	var body object
	switch resp.Decision {
	case ApprovalAccept, ApprovalAcceptForSession:
		body = object{
			"behavior":     "allow",
			"updatedInput": inputVal,
		}
		if resp.Decision == ApprovalAcceptForSession {
			if list, ok := suggestions.([]any); ok && len(list) > 0 {
				body["updatedPermissions"] = list
			}
		}
	default:
		msg := strings.TrimSpace(resp.Feedback)
		if msg == "" {
			if resp.Decision == ApprovalCancel {
				msg = "permission cancelled"
			} else {
				msg = "permission denied"
			}
		}
		body = object{
			"behavior": "deny",
			"message":  msg,
		}
		if resp.Decision == ApprovalCancel {
			body["interrupt"] = true
		}
	}
	return object{
		"type": "control_response",
		"response": object{
			"subtype":    "success",
			"request_id": rawID,
			"response":   body,
		},
	}
}

func claudeApprovalSummary(toolName string, req object) string {
	in := child(req, "input")
	detail := cmp.Or(
		str(in, "command"),
		str(in, "file_path"),
		str(in, "path"),
		str(in, "url"),
		str(req, "decision_reason"),
		str(req, "blocked_path"),
	)
	if detail == "" && in != nil && len(in) > 0 {
		detail = string(agentobs.RedactJSON(raw(in)))
	}
	switch {
	case toolName != "" && detail != "":
		return toolName + ": " + detail
	case detail != "":
		return detail
	default:
		return cmp.Or(toolName, str(req, "subtype"))
	}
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
