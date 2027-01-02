package agentexec

import (
	"cmp"
	"errors"
	"fmt"
	"maps"
	"strings"

	"github.com/thinkseek/spawn-node/agentobs"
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
	if d.Attended {
		p["approvalPolicy"] = "on-request"
	} else if d.OneShot {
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
	if id := str(p, "conversationId"); id != "" && id != d.thread {
		return turnOutcome{status: turnRunning}, nil
	}
	if m["id"] != nil && method != "" {
		if !d.Attended || !isCodexApprovalMethod(method) {
			d.emit(TurnItem{Kind: "blocked", Text: agentobs.RedactString(method)})
			return turnOutcome{status: turnRunning}, d.write(object{
				"jsonrpc": "2.0",
				"id":      m["id"],
				"error":   object{"code": -32601, "message": "interactive request unavailable"},
			})
		}
		rawID := m["id"]
		reqID := fmt.Sprint(rawID)
		toolName, summary := codexApprovalMeta(method, p)
		options := []ApprovalOption{
			{Decision: ApprovalAccept, Label: "Accept"},
			{Decision: ApprovalAcceptForSession, Label: "Accept for session"},
			{Decision: ApprovalDecline, Label: "Decline"},
			{Decision: ApprovalCancel, Label: "Cancel"},
		}
		pa := &pendingApproval{
			requestID: reqID,
			respond: func(resp ApprovalResponse) (string, error) {
				return "", d.write(codexApprovalResponse(rawID, method, resp))
			},
			cancel: func(reason string) error {
				return d.write(codexApprovalResponse(rawID, method, ApprovalResponse{
					RequestID: reqID,
					Decision:  ApprovalCancel,
					Feedback:  reason,
				}))
			},
		}
		d.emitApprovalPending(pa, ApprovalPendingPayload{
			Method:   method,
			ToolName: toolName,
			Summary:  summary,
			Input:    raw(p),
			Options:  options,
		})
		return turnOutcome{status: turnRunning}, nil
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
				txt := str(item, "text")
				d.noteReport(txt)
				d.emit(TurnItem{Kind: "assistant_message", Text: txt})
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

func isCodexApprovalMethod(method string) bool {
	switch method {
	case "item/commandExecution/requestApproval",
		"item/fileChange/requestApproval",
		"execCommandApproval",
		"applyPatchApproval":
		return true
	default:
		return false
	}
}

func codexApprovalResponse(rawID any, method string, resp ApprovalResponse) object {
	var wireDecision any = string(resp.Decision)
	switch method {
	case "execCommandApproval", "applyPatchApproval":
		switch resp.Decision {
		case ApprovalAccept:
			wireDecision = "approved"
		case ApprovalAcceptForSession:
			wireDecision = "approved_for_session"
		case ApprovalDecline:
			msg := strings.TrimSpace(resp.Feedback)
			if msg == "" {
				msg = "approval declined"
			}
			wireDecision = object{"denied": object{"rejection": msg}}
		default:
			wireDecision = "abort"
		}
	}
	return object{
		"jsonrpc": "2.0",
		"id":      rawID,
		"result":  object{"decision": wireDecision},
	}
}

func codexApprovalMeta(method string, p object) (toolName, summary string) {
	switch method {
	case "item/commandExecution/requestApproval":
		toolName = "commandExecution"
		summary = cmp.Or(str(p, "command"), str(p, "reason"), method)
	case "execCommandApproval":
		toolName = "commandExecution"
		cmd := str(p, "command")
		if cmd == "" {
			if argv, ok := p["command"].([]any); ok {
				parts := make([]string, 0, len(argv))
				for _, a := range argv {
					if s, ok := a.(string); ok && s != "" {
						parts = append(parts, s)
					}
				}
				cmd = strings.Join(parts, " ")
			}
		}
		summary = cmp.Or(cmd, str(p, "reason"), method)
	case "item/fileChange/requestApproval", "applyPatchApproval":
		toolName = "fileChange"
		summary = cmp.Or(str(p, "reason"), str(p, "grantRoot"), method)
	default:
		toolName = method
		summary = cmp.Or(str(p, "reason"), method)
	}
	return toolName, summary
}
