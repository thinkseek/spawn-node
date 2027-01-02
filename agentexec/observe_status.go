package agentexec

import (
	"bytes"
	"cmp"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/thinkseek/spawn-node/agentbackend"
	"github.com/thinkseek/spawn-node/agentobs"
	"github.com/thinkseek/spawn-node/proto"
)

const (
	transcriptFreshWindow, maxTranscriptTailBytes, maxTranscriptScanDirs = 10 * time.Minute, 8192, 128
	spinnerRunes                                                         = "⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏◐◓◑◒⣾⣽⣻⢿⡿⣟⣯⣷"
)

var (
	shellNames    = map[string]bool{"sh": true, "bash": true, "zsh": true, "fish": true, "dash": true, "ash": true, "ksh": true, "tcsh": true, "csh": true, "login": true, "su": true, "sudo": true, "env": true, "timeout": true, "stdbuf": true, "script": true, "caffeinate": true}
	sidecarTokens = []string{"mcp-server", "mcp_server", "language_server", "language-server", "crashpad", "dbus-daemon", "gpg-agent", "ssh-agent", "keep-agent"}
	blockedCues   = []string{"waiting for approval", "needs approval", "allow once", "等待确认"}
	apiErrorCues  = [][2]string{
		{"no eligible upstream account", "API 故障 (无可用账号/503)"},
		{"\"no_account\"", "API 故障 (无可用账号/503)"},
		{"request rejected (429)", "API 故障 (429 限流)"},
		{"api error: 429", "API 故障 (429 限流)"},
		{"rate_limit_error", "API 故障 (429 限流)"},
		{"rate limit exceeded", "API 故障 (429 限流)"},
		{"too many requests", "API 故障 (429 限流)"},
		{"resource_exhausted", "API 故障 (429 限流)"},
		{"quota_exhausted", "API 故障 (配额耗尽)"},
		{"quota reached", "API 故障 (配额耗尽)"},
		{"insufficient_quota", "API 故障 (配额耗尽)"},
		{"api error: 503", "API 故障 (503)"},
		{"api error: 502", "API 故障 (502)"},
		{"api error: 504", "API 故障 (504 超时)"},
		{"api error: 529", "API 故障 (529 过载)"},
		{"overloaded_error", "API 故障 (529 过载)"},
		{"api error: 500", "API 故障 (500)"},
		{"internal_server_error", "API 故障 (500)"},
		{"api error: 402", "API 故障 (402 余额不足)"},
		{"insufficient balance", "API 故障 (余额不足)"},
		{"api error: 401", "API 故障 (401 鉴权失败)"},
		{"api error: 403", "API 故障 (403 鉴权拒绝)"},
		{"authentication_error", "API 故障 (鉴权失败)"},
		{"invalid x-api-key", "API 故障 (密钥无效)"},
	}
)

var quotaAPIErrorContextRE = regexp.MustCompile(`\b(?:api error|request rejected|http 429|status 429|429 too many|quota_exhausted|rate_limit)\b|\(429\)`)

func hasAPIErrorContext(lo string) bool {
	return quotaAPIErrorContextRE.MatchString(lo)
}

func hasQuotaAPIError(lo string) bool {
	for _, line := range strings.Split(lo, "\n") {
		if hasAPIErrorContext(line) && (strings.Contains(line, "upstream account quota") || strings.Contains(line, "quota usage limit")) {
			return true
		}
	}
	return false
}

func apiErrorActivity(text string) string {
	lo := strings.ToLower(text)
	if hasQuotaAPIError(lo) {
		return "API 故障 (配额耗尽)"
	}
	for _, cue := range apiErrorCues {
		if strings.Contains(lo, cue[0]) {
			return cue[1]
		}
	}
	return ""
}

func cliBlockerActivity(text string) string {
	lo := strings.ToLower(text)
	switch {
	case (strings.Contains(lo, "update available") && (strings.Contains(lo, "enter continue") || strings.Contains(lo, "esc skip") || strings.Contains(lo, "update now"))) || (strings.Contains(lo, "enter continue") && strings.Contains(lo, "esc skip")):
		return "等待终端确认 (CLI 更新提示)"
	case strings.Contains(lo, "syntax theme:") || strings.Contains(lo, "choose the text style") || strings.Contains(lo, "yes, i trust this folder") || strings.Contains(lo, "make auto mode your default"):
		return "等待终端确认 (首次引导)"
	default:
		return ""
	}
}

// classifyGuardianAPIFault maps bounded raw screen/transcript text to a closed
// 6-value GuardianFallbackReason plus any trusted retry wait duration.
func classifyGuardianAPIFault(rawScreen, rawTail string, now func() time.Time) (string, time.Duration, bool) {
	combined := strings.TrimSpace(rawScreen + "\n" + rawTail)
	if len(combined) > 16<<10 {
		combined = combined[len(combined)-(16<<10):]
	}
	if out, waitS, trusted := classifyKeepError(combined, now); out != "" {
		switch out {
		case "auth_broken":
			return proto.GuardianFallbackReasonAuthError, 0, false
		case "quota_exhausted":
			return proto.GuardianFallbackReasonQuotaExhausted, time.Duration(waitS) * time.Second, trusted
		case "rate_limited":
			return proto.GuardianFallbackReasonRateLimited, time.Duration(waitS) * time.Second, trusted
		case "endpoint_5xx":
			return proto.GuardianFallbackReasonAPIError, 0, false
		}
	}
	lo := strings.ToLower(combined)
	switch {
	case hasAnySubstr(lo, []string{"insufficient balance", "api error: 402", "quota_exhausted", "quota reached", "insufficient_quota"}) || hasQuotaAPIError(lo):
		n, trusted := keepRetryWindowTrusted(combined, now, 0)
		return proto.GuardianFallbackReasonQuotaExhausted, time.Duration(n) * time.Second, trusted
	case hasAnySubstr(lo, []string{"rate_limit", "rate limit exceeded", "too many requests", "resource_exhausted", "api error: 429", "request rejected (429)"}):
		n, trusted := keepRetryWindowTrusted(combined, now, 0)
		return proto.GuardianFallbackReasonRateLimited, time.Duration(n) * time.Second, trusted
	case hasAnySubstr(lo, []string{"api error: 403", "api error: 401", "authentication_error", "invalid x-api-key"}):
		return proto.GuardianFallbackReasonAuthError, 0, false
	default:
		return proto.GuardianFallbackReasonAPIError, 0, false
	}
}

type procIndex struct{ children map[uint32][]HostProcess }

func newProcIndex(procs []HostProcess) *procIndex {
	if len(procs) == 0 {
		return nil
	}
	idx := &procIndex{children: make(map[uint32][]HostProcess, len(procs))}
	for _, p := range procs {
		if p.PID > 0 && p.PPID > 0 && p.PPID != p.PID {
			idx.children[p.PPID] = append(idx.children[p.PPID], p)
		}
	}
	return idx
}

func isShellComm(name string) bool {
	return shellNames[strings.ToLower(strings.TrimPrefix(filepath.Base(strings.TrimSpace(name)), "-"))]
}

func hasAnySubstr(s string, subs []string) bool {
	return slices.ContainsFunc(subs, func(tok string) bool { return strings.Contains(s, tok) })
}

func isDefunctOrStub(s string) bool {
	t := strings.TrimSpace(s)
	if t == "" || t == "." || t == "/" || strings.Contains(strings.ToLower(t), "defunct") {
		return true
	}
	if (strings.HasPrefix(t, "[") && strings.HasSuffix(t, "]")) ||
		(strings.HasPrefix(t, "<") && strings.HasSuffix(t, ">")) {
		return true
	}
	base := filepath.Base(t)
	return base == "" || base == "." || base == "/" ||
		(strings.HasPrefix(base, "[") && strings.HasSuffix(base, "]")) ||
		(strings.HasPrefix(base, "<") && strings.HasSuffix(base, ">"))
}

func hasDefunctTagArg(argv []string) bool {
	for _, a := range argv {
		lo := strings.ToLower(strings.TrimSpace(a))
		if lo == "<defunct>" || lo == "(defunct)" {
			return true
		}
	}
	return false
}

func isDefunctProc(p HostProcess) bool {
	comm := strings.TrimSpace(p.Comm)
	if comm != "" && isDefunctOrStub(comm) {
		return true
	}
	if len(p.Argv) > 0 && (isDefunctOrStub(p.Argv[0]) || hasDefunctTagArg(p.Argv[1:])) {
		return true
	}
	return comm == "" && len(p.Argv) == 0 && strings.TrimSpace(p.Agent) == ""
}

func (idx *procIndex) inspect(rootPID uint32) (descAgent, descCwd, activeCmd string) {
	if idx == nil || rootPID == 0 {
		return "", "", ""
	}
	seen, q, bestDepth, bestCmd, shFallback := map[uint32]bool{rootPID: true}, [][2]uint32{{rootPID, 0}}, uint32(0), "", ""
	for len(q) > 0 && len(seen) < 64 {
		cur := q[0]
		q = q[1:]
		for _, ch := range idx.children[cur[0]] {
			if seen[ch.PID] {
				continue
			}
			depth := cur[1] + 1
			seen[ch.PID], q = true, append(q, [2]uint32{ch.PID, depth})
			if isDefunctProc(ch) {
				continue
			}
			comm := strings.ToLower(filepath.Base(ch.Comm))
			sidecar := (skipProcNames[comm] && !isShellComm(comm)) || hasAnySubstr(strings.ToLower(comm+" "+strings.Join(ch.Argv, " ")), sidecarTokens)
			switch {
			case cmp.Or(ch.Agent, matchAgentName(ch.Comm)) != "":
				if descAgent == "" {
					descAgent, descCwd = cmp.Or(ch.Agent, matchAgentName(ch.Comm)), ch.Cwd
				}
			case sidecar:
			case isShellComm(ch.Comm):
				for i := 1; i+1 < len(ch.Argv) && shFallback == ""; i++ {
					if ch.Argv[i] == "-c" || ch.Argv[i] == "-lc" {
						shFallback = strings.TrimSpace(ch.Argv[i+1])
					}
				}
			case depth >= bestDepth:
				commFallback := ""
				if c := strings.TrimSpace(ch.Comm); c != "" && !isDefunctOrStub(c) {
					commFallback = strings.TrimSpace(filepath.Base(c))
				}
				if cmd := cmp.Or(formatArgvSummary(ch.Argv), commFallback); cmd != "" {
					bestDepth, bestCmd = depth, cmd
				}
			}
		}
	}
	return descAgent, descCwd, cmp.Or(bestCmd, shFallback)
}

func formatArgvSummary(argv []string) string {
	if len(argv) == 0 || isDefunctOrStub(argv[0]) || hasDefunctTagArg(argv[1:]) {
		return ""
	}
	red := redactArgv(argv)
	parts := []string{filepath.Base(strings.TrimSpace(red[0]))}
	for _, a := range red[1:] {
		if a = strings.TrimSpace(a); a != "" && len(parts) < 6 {
			parts = append(parts, a)
		}
	}
	return strings.Join(parts, " ")
}

func sanitizeActivity(s string) string {
	return proto.SanitizeActivity(agentobs.RedactString(proto.StripANSI(s)))
}

func activityPtr(s string) *string {
	if clean := sanitizeActivity(s); clean != "" {
		return &clean
	}
	return nil
}

type statusInput struct {
	Alive                                         bool
	PID                                           uint32
	Cwd, Title, FgCommand, ScreenText, KnownAgent string
	Argv                                          []string
	OSC                                           *herdrOscRaw
	Procs                                         *procIndex
	ReadAgentTail                                 func(agent, cwd string) string
}

func isRateLimitText(text string) bool {
	lo := strings.ToLower(text)
	return hasQuotaAPIError(lo) || hasAnySubstr(lo, []string{
		"429", "限流", "配额耗尽", "rate_limit", "rate limit", "too many requests",
		"resource_exhausted", "quota_exhausted", "quota reached", "insufficient_quota", "usage limit",
	})
}

func phaseFromAPIError(act string) agentbackend.AgentPhase {
	if isRateLimitText(act) {
		return agentbackend.PhaseRateLimited
	}
	return agentbackend.PhaseError
}

func deriveTerminalStatusAndActivity(in statusInput) (*string, string, *string) {
	agentPtr, _, status, act := deriveTerminalPhaseAndActivity(in)
	return agentPtr, status, act
}

// deriveTerminalPhaseAndActivity derives real agent name, closed 7-state
// AgentPhase, legacy 4-state agent_status, and redacted <=120-char activity.
func deriveTerminalPhaseAndActivity(in statusInput) (*string, agentbackend.AgentPhase, string, *string) {
	oscApp, cmd0 := "", ""
	if in.OSC != nil {
		oscApp = in.OSC.App
	}
	if len(in.Argv) > 0 {
		cmd0 = filepath.Base(in.Argv[0])
	}
	descAgent, descCwd, activeCmd := in.Procs.inspect(in.PID)
	agentName := cmp.Or(in.KnownAgent, matchAgentName(cmd0), matchAgentName(oscApp), matchAgentName(in.FgCommand), matchAgentName(in.Title), descAgent)
	var agentPtr *string
	if agentName != "" {
		agentPtr = &agentName
	}
	if !in.Alive {
		return agentPtr, agentbackend.PhaseUnknown, "unknown", nil
	}
	cwd := cmp.Or(in.Cwd, descCwd)
	if in.OSC != nil {
		detail := cmp.Or(strings.TrimSpace(in.OSC.Msg), strings.TrimSpace(in.OSC.Title))
		switch strings.ToLower(strings.TrimSpace(in.OSC.State)) {
		case "needs_approval":
			return agentPtr, agentbackend.PhaseWaitingApproval, "blocked", activityPtr(cmp.Or(detail, "等待确认"))
		case "input":
			return agentPtr, agentbackend.PhaseWaitingInput, "blocked", activityPtr(cmp.Or(detail, "等待确认"))
		case "blocked", "waiting":
			ph := agentbackend.PhaseWaitingInput
			if hasAnySubstr(strings.ToLower(detail), blockedCues) || strings.Contains(strings.ToLower(in.OSC.Kind), "approv") {
				ph = agentbackend.PhaseWaitingApproval
			}
			return agentPtr, ph, "blocked", activityPtr(cmp.Or(detail, "等待确认"))
		case "working", "running", "busy":
			if detail == "" && activeCmd != "" {
				detail = "运行: " + activeCmd
			} else if detail == "" && agentName != "" && in.ReadAgentTail != nil {
				_, detail = parseTranscriptActivity(agentName, in.ReadAgentTail(agentName, cwd))
			}
			return agentPtr, agentbackend.PhaseWorking, "working", activityPtr(detail)
		case "idle", "ready", "done":
			return agentPtr, agentbackend.PhaseIdle, "idle", activityPtr(cmp.Or(detail, "待命"))
		}
	}
	if activeCmd != "" {
		return agentPtr, agentbackend.PhaseWorking, "working", activityPtr("运行: " + activeCmd)
	}
	if fg := strings.TrimSpace(in.FgCommand); fg != "" && !isDefunctOrStub(fg) && !isShellComm(fg) && matchAgentName(fg) == "" && !skipProcNames[strings.ToLower(filepath.Base(fg))] {
		return agentPtr, agentbackend.PhaseWorking, "working", activityPtr("运行: " + fg)
	}
	if agentName != "" && in.ReadAgentTail != nil {
		if ph, st, act := parseTranscriptPhase(agentName, in.ReadAgentTail(agentName, cwd)); st != "" {
			return agentPtr, ph, st, activityPtr(act)
		}
	}
	hay := in.Title
	screenTail := ""
	if in.ScreenText != "" {
		var nonEmpty []string
		for _, ln := range strings.Split(proto.StripANSI(in.ScreenText), "\n") {
			if t := strings.TrimSpace(ln); t != "" {
				nonEmpty = append(nonEmpty, t)
			}
		}
		if len(nonEmpty) > 0 {
			screenTail = strings.Join(nonEmpty[max(0, len(nonEmpty)-12):], "\n")
			hay += "\n" + strings.Join(nonEmpty[max(0, len(nonEmpty)-6):], "\n")
		}
	}
	switch {
	case hasAnySubstr(strings.ToLower(hay), blockedCues):
		return agentPtr, agentbackend.PhaseWaitingApproval, "blocked", activityPtr("等待确认")
	case apiErrorActivity(screenTail) != "":
		act := apiErrorActivity(screenTail)
		return agentPtr, phaseFromAPIError(act), "blocked", activityPtr(act)
	case cliBlockerActivity(screenTail) != "":
		return agentPtr, agentbackend.PhaseWaitingInput, "blocked", activityPtr(cliBlockerActivity(screenTail))
	case strings.ContainsAny(in.Title, spinnerRunes):
		return agentPtr, agentbackend.PhaseWorking, "working", activityPtr(strings.TrimSpace(strings.TrimLeft(in.Title, spinnerRunes+" ")))
	case agentName != "" || (cmd0 != "" && isShellComm(cmd0)) || (in.FgCommand != "" && isShellComm(in.FgCommand)):
		return agentPtr, agentbackend.PhaseIdle, "idle", activityPtr("待命")
	case formatArgvSummary(in.Argv) != "":
		return agentPtr, agentbackend.PhaseWorking, "working", activityPtr("运行: " + formatArgvSummary(in.Argv))
	default:
		return agentPtr, agentbackend.PhaseUnknown, "unknown", nil
	}
}

type transcriptEntry struct {
	Type, Subtype, Status string
	IsApiErrorMessage     bool `json:"isApiErrorMessage"`
	Message               struct{ Content json.RawMessage }
	ToolCalls             []struct {
		Name string
		Args json.RawMessage
	} `json:"tool_calls"`
	Payload struct {
		Type, Role, Name, Phase string
		Arguments, Command      json.RawMessage
	}
}

func parseTranscriptActivity(agent, tail string) (string, string) {
	_, st, act := parseTranscriptPhase(agent, tail)
	return st, act
}

func parseTranscriptPhase(agent, tail string) (agentbackend.AgentPhase, string, string) {
	lines := strings.Split(tail, "\n")
	for i := len(lines) - 1; i >= 0; i-- {
		raw := strings.TrimSpace(lines[i])
		var e transcriptEntry
		if raw == "" || raw[0] != '{' || json.Unmarshal([]byte(raw), &e) != nil {
			continue
		}
		switch agent {
		case "claude":
			if e.Type == "user" || e.Type == "progress" {
				return agentbackend.PhaseWorking, "working", "思考中"
			}
			if e.Type == "system" && e.Subtype == "turn_duration" {
				return agentbackend.PhaseIdle, "idle", "待命"
			}
			if e.Type != "assistant" {
				continue
			}
			var blocks []struct {
				Type, Name, Text string
				Input            json.RawMessage
			}
			if json.Unmarshal(e.Message.Content, &blocks) == nil {
				hasThinking, hasText := false, false
				for j := len(blocks) - 1; j >= 0; j-- {
					switch blocks[j].Type {
					case "tool_use":
						if blocks[j].Name != "" {
							st, act := toolCallStatus(blocks[j].Name, blocks[j].Input)
							if st == "blocked" {
								return agentbackend.PhaseWaitingInput, st, act
							}
							return agentbackend.PhaseWorking, st, act
						}
					case "text":
						if errAct := apiErrorActivity(blocks[j].Text); errAct != "" {
							return phaseFromAPIError(errAct), "blocked", errAct
						}
						hasText = true
					case "thinking":
						hasThinking = true
					}
				}
				if e.IsApiErrorMessage {
					return agentbackend.PhaseError, "blocked", "API 故障"
				}
				if hasThinking && !hasText {
					return agentbackend.PhaseWorking, "working", "思考中"
				}
			}
			if e.IsApiErrorMessage {
				return agentbackend.PhaseError, "blocked", "API 故障"
			}
			return agentbackend.PhaseIdle, "idle", "待命"
		case "agy", "antigravity":
			st := strings.ToUpper(strings.TrimSpace(e.Status))
			switch {
			case strings.Contains(st, "APPROV"):
				return agentbackend.PhaseWaitingApproval, "blocked", "等待确认"
			case hasAnySubstr(st, []string{"WAIT", "BLOCK"}):
				return agentbackend.PhaseWaitingInput, "blocked", "等待确认"
			case st == "ERROR":
				if errAct := apiErrorActivity(raw); errAct != "" {
					return phaseFromAPIError(errAct), "blocked", errAct
				}
				return agentbackend.PhaseError, "blocked", "API 故障"
			case len(e.ToolCalls) > 0 && (st != "DONE" && st != "ERROR" || e.Type == "PLANNER_RESPONSE"):
				tc := e.ToolCalls[len(e.ToolCalls)-1]
				ts, act := toolCallStatus(tc.Name, tc.Args)
				if ts == "blocked" {
					return agentbackend.PhaseWaitingInput, ts, act
				}
				return agentbackend.PhaseWorking, ts, act
			case (st != "" && st != "DONE" && st != "ERROR") || e.Type == "USER_INPUT":
				return agentbackend.PhaseWorking, "working", "思考中"
			case e.Type == "PLANNER_RESPONSE":
				if errAct := apiErrorActivity(string(e.Message.Content)); errAct != "" {
					return phaseFromAPIError(errAct), "blocked", errAct
				}
				return agentbackend.PhaseIdle, "idle", "待命"
			}
		case "codex":
			pt := strings.ToLower(strings.TrimSpace(e.Payload.Type))
			switch {
			case e.Type == "event_msg" && (pt == "task_failed" || pt == "turn_failed"):
				if errAct := apiErrorActivity(raw); errAct != "" {
					return phaseFromAPIError(errAct), "blocked", errAct
				}
				return agentbackend.PhaseIdle, "idle", "待命"
			case e.Type == "event_msg" && pt == "turn_aborted":
				return agentbackend.PhaseIdle, "idle", "待命"
			case e.Type == "response_item" && (pt == "reasoning" || pt == "message" && e.Payload.Role == "assistant" && e.Payload.Phase == "commentary"):
				return agentbackend.PhaseWorking, "working", "思考中"
			case e.Type == "event_msg" && (pt == "exec_approval_request" || pt == "apply_patch_approval_request"):
				return agentbackend.PhaseWaitingApproval, "blocked", "等待确认"
			case e.Type == "event_msg" && pt == "request_user_input":
				return agentbackend.PhaseWaitingInput, "blocked", "等待确认"
			case (e.Type == "event_msg" && (pt == "task_complete" || pt == "turn_complete")) || (e.Type == "response_item" && pt == "message" && e.Payload.Role == "assistant"):
				return agentbackend.PhaseIdle, "idle", "待命"
			case e.Type == "event_msg" && pt == "exec_command_begin":
				if arr := []string(nil); json.Unmarshal(e.Payload.Command, &arr) == nil && len(arr) > 0 {
					if cmd := formatArgvSummary(arr); cmd != "" {
						return agentbackend.PhaseWorking, "working", "运行: " + cmd
					}
				} else if s := ""; json.Unmarshal(e.Payload.Command, &s) == nil && strings.TrimSpace(s) != "" {
					return agentbackend.PhaseWorking, "working", "运行: " + strings.TrimSpace(s)
				}
				return agentbackend.PhaseWorking, "working", "执行命令"
			case e.Type == "response_item" && (pt == "function_call" || pt == "custom_tool_call"):
				ts, act := toolCallStatus(e.Payload.Name, e.Payload.Arguments)
				if ts == "blocked" {
					return agentbackend.PhaseWaitingInput, ts, act
				}
				return agentbackend.PhaseWorking, ts, act
			case (e.Type == "event_msg" && (pt == "task_started" || pt == "agent_reasoning")) || (e.Type == "response_item" && (pt == "function_call_output" || pt == "custom_tool_call_output" || (pt == "message" && e.Payload.Role == "user"))):
				return agentbackend.PhaseWorking, "working", "思考中"
			}
		default:
			return "", "", ""
		}
	}
	return "", "", ""
}

func toolCallStatus(name string, rawArgs json.RawMessage) (string, string) {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "askuserquestion", "ask_question", "request_user_input":
		return "blocked", "等待确认"
	}
	tool, trimmed := cmp.Or(strings.TrimSpace(name), "tool"), bytes.TrimSpace(rawArgs)
	if len(trimmed) > 0 && trimmed[0] == '"' {
		var inner string
		if json.Unmarshal(trimmed, &inner) == nil {
			trimmed = bytes.TrimSpace([]byte(inner))
		}
	}
	var m map[string]json.RawMessage
	if len(trimmed) == 0 || trimmed[0] != '{' || json.Unmarshal(trimmed, &m) != nil {
		return "working", tool
	}
	for _, k := range []string{"toolSummary", "description", "command", "CommandLine", "cmd", "query", "pattern", "file_path", "Path", "TargetFile", "SearchPath", "path"} {
		var s string
		if v, ok := m[k]; ok && json.Unmarshal(v, &s) == nil && strings.TrimSpace(s) != "" {
			if s = strings.TrimSpace(s); strings.Contains(strings.ToLower(k), "path") || k == "TargetFile" {
				s = filepath.Base(strings.TrimRight(s, "/"))
			}
			return "working", tool + ": " + s
		}
	}
	return "working", tool
}

func defaultReadAgentTail(claudeFn func(string) string) func(agent, cwd string) string {
	return func(agent, cwd string) string {
		if agent == "claude" {
			if claudeFn != nil {
				return claudeFn(cwd)
			}
			return readClaudeTailMaxAge(cwd, transcriptFreshWindow)
		}
		return readAgentTailScoped(agent, cwd, "", "", "", time.Time{})
	}
}

func codexMatchesCwd(path, cwd string) bool {
	f, _, err := openRegularPinned(path)
	if err != nil {
		return false
	}
	var buf [2048]byte
	n, _ := f.Read(buf[:])
	_ = f.Close()
	var meta struct{ Payload struct{ Cwd string } }
	line, _, _ := bytes.Cut(buf[:n], []byte("\n"))
	return json.Unmarshal(line, &meta) == nil && meta.Payload.Cwd != "" && filepath.Clean(meta.Payload.Cwd) == filepath.Clean(cwd)
}

func readFileTailIfFresh(path string, maxAge time.Duration) string {
	return readFileTail(path, maxAge, maxTranscriptTailBytes)
}
func readFileTail(path string, maxAge time.Duration, limit int64) string {
	fi, err := os.Lstat(path)
	if err != nil || fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() || (maxAge > 0 && time.Since(fi.ModTime()) > maxAge) {
		return ""
	}
	f, ffi, err := openRegularPinned(path)
	if err != nil {
		return ""
	}
	defer f.Close()
	if ffi.Size() > limit {
		_, _ = f.Seek(-limit, io.SeekEnd)
	}
	raw, _ := io.ReadAll(io.LimitReader(f, limit))
	return string(raw)
}

// readAgentTailScoped reads the newest JSONL transcript tail inside the active
// candidate's isolated dirs and ignores files modified before minModTime.
func readAgentTailScoped(agent, cwd, home, claudeCfg, codexDir string, minMod time.Time) string {
	if home == "" && claudeCfg == "" && codexDir == "" {
		home, _ = os.UserHomeDir()
	}
	newest, newestT := "", time.Time{}
	switch agent {
	case "claude":
		if cfgDir := cmp.Or(claudeCfg, filepath.Join(home, ".claude")); cwd != "" && (claudeCfg != "" || home != "") {
			dir := filepath.Join(cfgDir, "projects", claudeProjectSlug(cwd))
			newest, _ = newestRegularInDirMinTime(dir, minMod, func(e os.DirEntry) string {
				if e.IsDir() || !strings.HasSuffix(e.Name(), ".jsonl") {
					return ""
				}
				return filepath.Join(dir, e.Name())
			})
		}
	case "agy", "antigravity":
		if home != "" {
			dir := filepath.Join(home, ".gemini", "antigravity-cli", "brain")
			newest, _ = newestRegularInDirMinTime(dir, minMod, func(e os.DirEntry) string {
				if !e.IsDir() {
					return ""
				}
				return filepath.Join(dir, e.Name(), ".system_generated", "logs", "transcript.jsonl")
			})
		}
	case "codex":
		if base := cmp.Or(codexDir, filepath.Join(home, ".codex")); codexDir != "" || home != "" {
			for _, day := range []time.Time{time.Now(), time.Now().Add(-24 * time.Hour)} {
				dir := filepath.Join(base, "sessions", day.Format("2006"), day.Format("01"), day.Format("02"))
				if p, mt := newestRegularInDirMinTime(dir, minMod, func(e os.DirEntry) string {
					if full := filepath.Join(dir, e.Name()); !e.IsDir() && strings.HasSuffix(e.Name(), ".jsonl") && (cwd == "" || codexMatchesCwd(full, cwd)) {
						return full
					}
					return ""
				}); p != "" && mt.After(newestT) {
					newest, newestT = p, mt
				}
			}
		}
	}
	if newest == "" {
		return ""
	}
	return readFileTailIfFresh(newest, transcriptFreshWindow)
}

func newestRegularInDir(dir string, candidate func(os.DirEntry) string) (string, time.Time) {
	return newestRegularInDirMinTime(dir, time.Time{}, candidate)
}

func newestRegularInDirMinTime(dir string, minModTime time.Time, candidate func(os.DirEntry) string) (string, time.Time) {
	entries, _ := os.ReadDir(dir)
	newest, newestT := "", time.Time{}
	for i := 0; i < len(entries) && i < maxTranscriptScanDirs; i++ {
		if p := candidate(entries[i]); p != "" {
			if fi, err := os.Lstat(p); err == nil && fi.Mode().IsRegular() && (minModTime.IsZero() || !fi.ModTime().Before(minModTime)) && fi.ModTime().After(newestT) {
				newestT, newest = fi.ModTime(), p
			}
		}
	}
	return newest, newestT
}
