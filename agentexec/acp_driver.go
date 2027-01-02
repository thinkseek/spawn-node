package agentexec

import (
	"cmp"
	"errors"
	"fmt"
	"strings"
	"unicode/utf8"

	"github.com/thinkseek/spawn-node/agentobs"
)

// acpTextMax bounds the buffered assistant text of one ACP turn.
const acpTextMax = 512 << 10

// acpCodec implements the Agent Client Protocol wire dialect. It owns the
// per-turn accumulation state; the streamDriver owns the turn lifecycle.
type acpCodec struct {
	text   strings.Builder
	report acpReportBuf
	tools  bool
}

func (c *acpCodec) needsInit() bool { return true }

func (c *acpCodec) init(d *streamDriver, rpc callRPC, server object) error {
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

func (c *acpCodec) begin(d *streamDriver, text string) error {
	c.text.Reset()
	c.report.reset()
	c.tools = false
	id, err := d.request("session/prompt", object{"sessionId": d.thread, "prompt": textInput(text)})
	d.promptID = id
	return err
}

func (c *acpCodec) partialReport() string {
	if !c.tools {
		return ""
	}
	return c.report.final()
}

// ACP has no live steer: a new prompt is queued and starts after the turn.
func (c *acpCodec) steer(*streamDriver, submission) (bool, error) { return false, nil }

func (c *acpCodec) interrupt(d *streamDriver, sub submission) error {
	if err := d.write(object{"jsonrpc": "2.0", "method": "session/cancel", "params": object{"sessionId": d.thread}}); err != nil {
		return err
	}
	d.accept(sub)
	return nil
}

func (c *acpCodec) handle(d *streamDriver, m object) (turnOutcome, error) {
	if m["method"] == nil && fmt.Sprint(m["id"]) == d.promptID {
		if m["error"] != nil {
			msg := str(child(m, "error"), "message")
			if msg == "" {
				msg = string(raw(m["error"]))
			}
			return classifyOutcome(msg), nil
		}
		result := child(m, "result")
		stopReason := str(result, "stopReason")
		text := strings.TrimSpace(c.text.String())
		if stopReason != "end_turn" {
			if stopReason == "max_tokens" && (c.tools || !isRefusalText(text)) {
				d.noteReport(c.report.final())
			}
			msg := fmt.Sprintf("agent turn ended with stopReason %q", stopReason)
			if text != "" {
				msg += ": " + text
			}
			return classifyOutcome(msg), nil
		}
		// A quota/auth/rate-limit refusal can come back as prose with no tool
		// calls and stopReason end_turn (agy acp exits 0): it is a failure,
		// not a completed turn, so Keep failover sees the refusal.
		if !c.tools && text != "" {
			if kind, _, _ := classifyKeepError(text, nil); kind != "" {
				return turnOutcome{status: turnProviderRefused, text: text}, nil
			}
		}
		if text != "" {
			// The runtime records the final message in the job log.
			d.emit(TurnItem{Kind: "assistant_message", Text: text})
		}
		d.noteReport(c.report.final())
		return turnOutcome{status: turnCompleted}, nil
	}
	p := child(m, "params")
	if str(p, "sessionId") != d.thread {
		return turnOutcome{status: turnRunning}, nil
	}
	switch str(m, "method") {
	case "session/request_permission":
		toolCall := child(p, "toolCall")
		title := str(toolCall, "title")
		if !d.Attended || m["id"] == nil {
			d.emit(TurnItem{Kind: "blocked", Text: agentobs.RedactString(title)})
			return turnOutcome{status: turnRunning}, d.write(object{
				"jsonrpc": "2.0",
				"id":      m["id"],
				"result":  object{"outcome": object{"outcome": "cancelled"}},
			})
		}
		rawID := m["id"]
		reqID := fmt.Sprint(rawID)
		opts := parseACPOptions(p["options"])
		toolName := cmp.Or(str(toolCall, "kind"), title)
		pa := &pendingApproval{
			requestID: reqID,
			respond: func(resp ApprovalResponse) (string, error) {
				outcome, rejectReason := acpSelectOutcome(opts, resp)
				if rejectReason != "" {
					return rejectReason, nil
				}
				return "", d.write(object{
					"jsonrpc": "2.0",
					"id":      rawID,
					"result":  object{"outcome": outcome},
				})
			},
			cancel: func(string) error {
				return d.write(object{
					"jsonrpc": "2.0",
					"id":      rawID,
					"result":  object{"outcome": object{"outcome": "cancelled"}},
				})
			},
		}
		d.emitApprovalPending(pa, ApprovalPendingPayload{
			Method:   "session/request_permission",
			ToolName: toolName,
			Summary:  acpApprovalSummary(toolCall),
			Input:    raw(toolCall),
			Options:  opts,
		})
		return turnOutcome{status: turnRunning}, nil
	case "session/update":
		u := child(p, "update")
		switch str(u, "sessionUpdate") {
		case "agent_message_chunk":
			txt := str(child(u, "content"), "text")
			c.appendText(txt)
			c.report.appendChunk(txt)
			d.emit(TurnItem{Kind: "assistant_delta", Text: txt})
		case "agent_thought_chunk":
			d.emit(TurnItem{Kind: "reasoning", Text: str(child(u, "content"), "text")})
		case "tool_call", "tool_call_update":
			c.tools = true
			c.report.toolBoundary()
			kind := "tool_call"
			if u["status"] == "completed" || u["status"] == "failed" {
				kind = "tool_result"
			}
			d.emit(TurnItem{Kind: kind, CallID: str(u, "toolCallId"), ToolName: str(u, "title"), Payload: raw(u)})
		}
	}
	return turnOutcome{status: turnRunning}, nil
}

// classifyOutcome maps a terminal failure text to the closed outcome ADT.
func classifyOutcome(text string) turnOutcome {
	if kind, _, _ := classifyKeepError(text, nil); kind != "" {
		return turnOutcome{status: turnProviderRefused, text: text}
	}
	return turnOutcome{status: turnFailed, text: text}
}

// appendText buffers a chunk up to acpTextMax bytes without splitting a
// UTF-8 sequence at the cap.
func (c *acpCodec) appendText(s string) {
	if c.text.Len() >= acpTextMax {
		return
	}
	if room := acpTextMax - c.text.Len(); len(s) > room {
		s = s[:room]
		for !utf8.ValidString(s) { // drop a rune split at the cap (at most 3 bytes)
			s = s[:len(s)-1]
		}
	}
	c.text.WriteString(s)
}

func parseACPOptions(v any) []ApprovalOption {
	rawOpts, _ := v.([]any)
	opts := make([]ApprovalOption, 0, len(rawOpts))
	for _, entry := range rawOpts {
		o, ok := entry.(object)
		if !ok {
			continue
		}
		oid := str(o, "optionId")
		if oid == "" {
			continue
		}
		kind := str(o, "kind")
		label := cmp.Or(str(o, "name"), str(o, "label"), oid)
		var dec ApprovalDecision
		switch kind {
		case "allow_once":
			dec = ApprovalAccept
		case "allow_always":
			dec = ApprovalAcceptForSession
		case "reject_once", "reject_always":
			dec = ApprovalDecline
		}
		opts = append(opts, ApprovalOption{
			OptionID: oid,
			Decision: dec,
			Label:    label,
			Kind:     kind,
		})
	}
	return opts
}

func acpSelectOutcome(opts []ApprovalOption, resp ApprovalResponse) (object, string) {
	if resp.Decision == ApprovalCancel {
		return object{"outcome": "cancelled"}, ""
	}
	if resp.OptionID != "" {
		for _, o := range opts {
			if o.OptionID == resp.OptionID {
				return object{"outcome": "selected", "optionId": o.OptionID}, ""
			}
		}
		return nil, ApprovalRejectUnknownOption
	}
	pickByKind := func(kinds ...string) (string, bool) {
		for _, want := range kinds {
			for _, o := range opts {
				if o.Kind == want {
					return o.OptionID, true
				}
			}
		}
		return "", false
	}
	switch resp.Decision {
	case ApprovalAccept:
		if oid, ok := pickByKind("allow_once", "allow_always"); ok {
			return object{"outcome": "selected", "optionId": oid}, ""
		}
		return nil, ApprovalRejectUnknownOption
	case ApprovalAcceptForSession:
		if oid, ok := pickByKind("allow_always", "allow_once"); ok {
			return object{"outcome": "selected", "optionId": oid}, ""
		}
		return nil, ApprovalRejectUnknownOption
	case ApprovalDecline:
		if oid, ok := pickByKind("reject_once", "reject_always"); ok {
			return object{"outcome": "selected", "optionId": oid}, ""
		}
		return object{"outcome": "cancelled"}, ""
	default:
		return nil, ApprovalRejectInvalidDecision
	}
}

func acpApprovalSummary(toolCall object) string {
	title := str(toolCall, "title")
	if in := child(toolCall, "rawInput"); in != nil {
		if detail := cmp.Or(str(in, "command"), str(in, "path"), str(in, "file_path")); detail != "" {
			if title != "" && !strings.Contains(title, detail) {
				return title + ": " + detail
			}
			return detail
		}
	}
	return title
}
