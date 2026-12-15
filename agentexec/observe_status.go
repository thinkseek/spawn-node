package agentexec

import (
	"bytes"
	"cmp"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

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
)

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

func (idx *procIndex) inspect(rootPID uint32) (descAgent, descCwd, activeCmd string) {
	if idx == nil || rootPID == 0 {
		return "", "", ""
	}
	type node struct {
		p     HostProcess
		depth int
	}
	seen, queue, bestDepth, bestCmd, shFallback := map[uint32]bool{rootPID: true}, make([]node, 0, len(idx.children[rootPID])), 0, "", ""
	for _, c := range idx.children[rootPID] {
		queue = append(queue, node{c, 1})
	}
	for len(queue) > 0 && len(seen) < 64 {
		cur := queue[0]
		queue = queue[1:]
		if seen[cur.p.PID] {
			continue
		}
		seen[cur.p.PID] = true
		p, comm := cur.p, strings.ToLower(filepath.Base(cur.p.Comm))
		joined, sidecar := strings.ToLower(comm+" "+strings.Join(p.Argv, " ")), skipProcNames[comm] && !isShellComm(comm)
		for _, tok := range sidecarTokens {
			sidecar = sidecar || strings.Contains(joined, tok)
		}
		if ag := cmp.Or(p.Agent, matchAgentName(p.Comm)); ag != "" {
			if descAgent == "" {
				descAgent, descCwd = ag, p.Cwd
			}
		} else if !sidecar {
			if isShellComm(p.Comm) {
				for i := 1; i+1 < len(p.Argv) && shFallback == ""; i++ {
					if p.Argv[i] == "-c" || p.Argv[i] == "-lc" {
						shFallback = strings.TrimSpace(p.Argv[i+1])
					}
				}
			} else if cur.depth >= bestDepth {
				if cmd := cmp.Or(formatArgvSummary(p.Argv), strings.TrimSpace(filepath.Base(p.Comm))); cmd != "" {
					bestDepth, bestCmd = cur.depth, cmd
				}
			}
		}
		for _, ch := range idx.children[p.PID] {
			if !seen[ch.PID] {
				queue = append(queue, node{ch, cur.depth + 1})
			}
		}
	}
	return descAgent, descCwd, cmp.Or(bestCmd, shFallback)
}

func formatArgvSummary(argv []string) string {
	if len(argv) == 0 {
		return ""
	}
	redacted := redactArgv(argv)
	parts := []string{filepath.Base(redacted[0])}
	for _, a := range redacted[1:] {
		if a = strings.TrimSpace(a); a != "" && len(parts) < 6 {
			parts = append(parts, a)
		}
	}
	return strings.Join(parts, " ")
}

func sanitizeActivity(s string) string {
	return proto.SanitizeActivity(agentobs.RedactString(stripANSI(s)))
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

// deriveTerminalStatusAndActivity derives real agent name, closed agent_status
// ("working"|"idle"|"blocked"|"unknown"), and redacted <=120-char activity.
func deriveTerminalStatusAndActivity(in statusInput) (*string, string, *string) {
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
		return agentPtr, "unknown", nil
	}
	cwd := cmp.Or(in.Cwd, descCwd)
	if in.OSC != nil {
		detail := cmp.Or(strings.TrimSpace(in.OSC.Msg), strings.TrimSpace(in.OSC.Title))
		switch strings.ToLower(strings.TrimSpace(in.OSC.State)) {
		case "blocked", "waiting", "needs_approval", "input":
			return agentPtr, "blocked", activityPtr(cmp.Or(detail, "等待确认"))
		case "working", "running", "busy":
			act := detail
			if act == "" && activeCmd != "" {
				act = "运行: " + activeCmd
			}
			if act == "" && agentName != "" && in.ReadAgentTail != nil {
				_, act = parseTranscriptActivity(agentName, in.ReadAgentTail(agentName, cwd))
			}
			return agentPtr, "working", activityPtr(act)
		case "idle", "ready", "done":
			return agentPtr, "idle", activityPtr(cmp.Or(detail, "待命"))
		}
	}
	if activeCmd != "" {
		return agentPtr, "working", activityPtr("运行: " + activeCmd)
	}
	if fg := strings.TrimSpace(in.FgCommand); fg != "" && !isShellComm(fg) && matchAgentName(fg) == "" && !skipProcNames[strings.ToLower(filepath.Base(fg))] {
		return agentPtr, "working", activityPtr("运行: " + fg)
	}
	if agentName != "" && in.ReadAgentTail != nil {
		if tStatus, tAct := parseTranscriptActivity(agentName, in.ReadAgentTail(agentName, cwd)); tStatus != "" {
			return agentPtr, tStatus, activityPtr(tAct)
		}
	}
	isBlocked := func(s string) bool {
		l := strings.ToLower(s)
		return strings.Contains(l, "waiting for approval") || strings.Contains(l, "needs approval") || strings.Contains(l, "allow once") || strings.Contains(l, "等待确认")
	}
	if isBlocked(in.Title) {
		return agentPtr, "blocked", activityPtr("等待确认")
	}
	if strings.ContainsAny(in.Title, spinnerRunes) {
		return agentPtr, "working", activityPtr(strings.TrimSpace(strings.TrimLeft(in.Title, spinnerRunes+" ")))
	}
	if in.ScreenText != "" {
		lines := strings.Split(strings.TrimSpace(stripANSI(in.ScreenText)), "\n")
		if isBlocked(strings.Join(lines[max(0, len(lines)-6):], "\n")) {
			return agentPtr, "blocked", activityPtr("等待确认")
		}
	}
	if agentName != "" || (cmd0 != "" && isShellComm(cmd0)) || (in.FgCommand != "" && isShellComm(in.FgCommand)) {
		return agentPtr, "idle", activityPtr("待命")
	}
	if len(in.Argv) > 0 && strings.TrimSpace(in.Argv[0]) != "" {
		return agentPtr, "working", activityPtr("运行: " + formatArgvSummary(in.Argv))
	}
	return agentPtr, "unknown", nil
}

type transcriptEntry struct {
	Type, Status string
	Message      struct{ Content json.RawMessage }
	ToolCalls    []struct {
		Name string
		Args json.RawMessage
	} `json:"tool_calls"`
	Payload struct {
		Type, Role, Name   string
		Arguments, Command json.RawMessage
	}
}

func parseTranscriptActivity(agent, tail string) (string, string) {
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
				return "working", "思考中"
			}
			if e.Type == "assistant" {
				var blocks []struct {
					Type, Name string
					Input      json.RawMessage
				}
				if json.Unmarshal(e.Message.Content, &blocks) == nil {
					for j := len(blocks) - 1; j >= 0; j-- {
						if blocks[j].Type == "tool_use" && blocks[j].Name != "" {
							return toolCallStatus(blocks[j].Name, blocks[j].Input)
						}
					}
				}
				return "idle", "待命"
			}
		case "agy", "antigravity":
			st := strings.ToUpper(strings.TrimSpace(e.Status))
			switch {
			case strings.Contains(st, "WAIT") || strings.Contains(st, "BLOCK") || strings.Contains(st, "APPROV"):
				return "blocked", "等待确认"
			case len(e.ToolCalls) > 0 && (st != "DONE" && st != "ERROR" || e.Type == "PLANNER_RESPONSE"):
				tc := e.ToolCalls[len(e.ToolCalls)-1]
				return toolCallStatus(tc.Name, tc.Args)
			case (st != "" && st != "DONE" && st != "ERROR") || e.Type == "USER_INPUT":
				return "working", "思考中"
			case e.Type == "PLANNER_RESPONSE":
				return "idle", "待命"
			}
		case "codex":
			pt := strings.ToLower(strings.TrimSpace(e.Payload.Type))
			switch {
			case e.Type == "event_msg" && (pt == "exec_approval_request" || pt == "apply_patch_approval_request" || pt == "request_user_input"):
				return "blocked", "等待确认"
			case e.Type == "event_msg" && (pt == "task_complete" || pt == "turn_complete"):
				return "idle", "待命"
			case e.Type == "event_msg" && pt == "exec_command_begin":
				var arr []string
				var s string
				if json.Unmarshal(e.Payload.Command, &arr) == nil && len(arr) > 0 {
					return "working", "运行: " + formatArgvSummary(arr)
				} else if json.Unmarshal(e.Payload.Command, &s) == nil && strings.TrimSpace(s) != "" {
					return "working", "运行: " + strings.TrimSpace(s)
				}
				return "working", "执行命令"
			case e.Type == "response_item" && (pt == "function_call" || pt == "custom_tool_call"):
				return toolCallStatus(e.Payload.Name, e.Payload.Arguments)
			case e.Type == "response_item" && pt == "message" && e.Payload.Role == "assistant":
				return "idle", "待命"
			case (e.Type == "event_msg" && (pt == "task_started" || pt == "agent_reasoning")) || (e.Type == "response_item" && (pt == "function_call_output" || pt == "custom_tool_call_output" || (pt == "message" && e.Payload.Role == "user"))):
				return "working", "思考中"
			}
		default:
			return "", ""
		}
	}
	return "", ""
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
	for _, k := range []string{"toolSummary", "description", "command", "CommandLine", "cmd", "query", "pattern"} {
		var s string
		if v, ok := m[k]; ok && json.Unmarshal(v, &s) == nil && strings.TrimSpace(s) != "" {
			return "working", tool + ": " + strings.TrimSpace(s)
		}
	}
	for _, k := range []string{"file_path", "Path", "TargetFile", "SearchPath", "path"} {
		var p string
		if v, ok := m[k]; ok && json.Unmarshal(v, &p) == nil && strings.TrimSpace(p) != "" {
			return "working", tool + ": " + filepath.Base(strings.TrimRight(strings.TrimSpace(p), "/"))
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
		home, _ := os.UserHomeDir()
		if home == "" {
			return ""
		}
		if agent == "agy" || agent == "antigravity" {
			brainDir := filepath.Join(home, ".gemini", "antigravity-cli", "brain")
			newest, _ := newestRegularInDir(brainDir, func(e os.DirEntry) string {
				if e.IsDir() {
					return filepath.Join(brainDir, e.Name(), ".system_generated", "logs", "transcript.jsonl")
				}
				return ""
			})
			return readFileTailIfFresh(newest, transcriptFreshWindow)
		}
		if agent != "codex" {
			return ""
		}
		var newest string
		var newestT time.Time
		for _, day := range []time.Time{time.Now(), time.Now().Add(-24 * time.Hour)} {
			dir := filepath.Join(home, ".codex", "sessions", day.Format("2006"), day.Format("01"), day.Format("02"))
			if p, mt := newestRegularInDir(dir, func(e os.DirEntry) string {
				if e.IsDir() || !strings.HasSuffix(e.Name(), ".jsonl") {
					return ""
				}
				full := filepath.Join(dir, e.Name())
				if cwd != "" && !codexMatchesCwd(full, cwd) {
					return ""
				}
				return full
			}); p != "" && mt.After(newestT) {
				newest, newestT = p, mt
			}
		}
		return readFileTailIfFresh(newest, transcriptFreshWindow)
	}
}

func codexMatchesCwd(path, cwd string) bool {
	f, err := os.Open(path)
	if err != nil {
		return false
	}
	var buf [2048]byte
	n, _ := f.Read(buf[:])
	_ = f.Close()
	var meta struct{ Payload struct{ Cwd string } }
	line, _, _ := bytes.Cut(buf[:n], []byte("\n"))
	return json.Unmarshal(line, &meta) != nil || meta.Payload.Cwd == "" || filepath.Clean(meta.Payload.Cwd) == filepath.Clean(cwd)
}

func readFileTailIfFresh(path string, maxAge time.Duration) string {
	fi, err := os.Lstat(path)
	if err != nil || !fi.Mode().IsRegular() || (maxAge > 0 && time.Since(fi.ModTime()) > maxAge) {
		return ""
	}
	f, err := os.Open(path)
	if err != nil {
		return ""
	}
	defer f.Close()
	if fi.Size() > maxTranscriptTailBytes {
		_, _ = f.Seek(-maxTranscriptTailBytes, io.SeekEnd)
	}
	raw, _ := io.ReadAll(io.LimitReader(f, maxTranscriptTailBytes))
	return string(raw)
}

func newestRegularInDir(dir string, candidate func(os.DirEntry) string) (string, time.Time) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return "", time.Time{}
	}
	var newest string
	var newestT time.Time
	for i, e := range entries {
		if i >= maxTranscriptScanDirs {
			break
		}
		if p := candidate(e); p != "" {
			if fi, err := os.Lstat(p); err == nil && fi.Mode().IsRegular() && fi.ModTime().After(newestT) {
				newestT, newest = fi.ModTime(), p
			}
		}
	}
	return newest, newestT
}
