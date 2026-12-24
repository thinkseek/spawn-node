package agentexec

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/thinkseek/spawn-node/agentobs"
	"github.com/thinkseek/spawn-node/proto"
)

const sourceLabelKey = "spawn.source"

// One stdio server can own many turns. IDs and content never leave the host.
type hostTurn struct{ source, id, status, t3Home string }

func isWrapperComm(comm string) bool {
	c := strings.ToLower(filepath.Base(comm))
	return c == "node" || c == "bun" || strings.HasPrefix(c, "python")
}

func (b *ObserveBackend) addProcesses(ctx context.Context, procs []HostProcess, idx *procIndex, owners map[uint32]bool, add func(proto.NodeTerminalSummary)) {
	parents := make(map[uint32]uint32, len(procs))
	t3 := map[uint32]bool{}
	for _, p := range procs {
		parents[p.PID] = p.PPID
		comm := filepath.Base(p.Comm)
		switch {
		case strings.HasPrefix(comm, "spawn-node"), comm == "spawn-hc", comm == "herdr-core", comm == "pa-harness":
			// Direct Spawn jobs publish their own TurnSession; herdr owns its PTYs; PA owns its app-server.
			owners[p.PID] = true
		case comm == "t3" || comm == "t3-code":
			t3[p.PID] = true
		}
	}
	for _, p := range procs {
		if ctx.Err() != nil {
			return
		}
		if p.PID == 0 || p.Agent == "" || isInfrastructure(p) || (owners[p.PID] && p.Agent != "pa") {
			continue
		}
		fromT3, owned := false, false
		for i, pid := 0, p.PPID; i < 64 && pid > 1; i, pid = i+1, parents[pid] {
			fromT3 = fromT3 || t3[pid]
			if owners[pid] {
				owned = true
				break
			}
		}
		if owned {
			continue
		}
		if isWrapperComm(p.Comm) && slices.ContainsFunc(idx.children[p.PID], func(ch HostProcess) bool { return ch.Agent == p.Agent && !isDefunctProc(ch) }) {
			continue
		}
		headless := isHeadlessAgent(p)
		turns := b.boundTurns(ctx, p, fromT3, headless)
		if len(turns) == 0 && !headless {
			_, status, _ := deriveTerminalStatusAndActivity(statusInput{Alive: true, PID: p.PID, Cwd: p.Cwd, KnownAgent: p.Agent, Procs: idx, ReadAgentTail: b.opts.ReadAgentTail})
			turns = []hostTurn{{source: p.Agent + "_cli", status: status}}
		}
		for _, turn := range turns {
			if headless && turn.status != "working" && turn.status != "blocked" {
				continue
			}
			add(b.processSummary(p, turn))
		}
	}
}

func defaultResolveT3Binary(t3Home string) string {
	if !filepath.IsAbs(t3Home) {
		return ""
	}
	isExec := func(p string) bool {
		fi, err := os.Stat(p)
		return err == nil && !fi.IsDir() && fi.Mode()&0o111 != 0
	}
	if cur := filepath.Join(t3Home, "runtime", "current", "t3"); isExec(cur) {
		return cur
	}
	matches, _ := filepath.Glob(filepath.Join(t3Home, "runtime", "versions", "*", "t3"))
	sort.Strings(matches)
	for i := len(matches) - 1; i >= 0; i-- {
		if isExec(matches[i]) {
			return matches[i]
		}
	}
	return ""
}

func (b *ObserveBackend) setT3Target(local string, t t3ControlTarget) {
	b.t3Mu.Lock()
	if b.t3Targets == nil {
		b.t3Targets = map[string]t3ControlTarget{}
	}
	b.t3Targets[local] = t
	b.t3Mu.Unlock()
}

func (b *ObserveBackend) getT3Target(local string) (t3ControlTarget, bool) {
	b.t3Mu.RLock()
	t, ok := b.t3Targets[local]
	b.t3Mu.RUnlock()
	return t, ok
}

func (b *ObserveBackend) lookupT3Target(ctx context.Context, local string) (t3ControlTarget, bool) {
	if t, ok := b.getT3Target(local); ok {
		return t, true
	}
	if b.opts.DisableHostScan {
		return t3ControlTarget{}, false
	}
	_, _ = b.list(ctx, false)
	return b.getT3Target(local)
}

func (b *ObserveBackend) processSummary(p HostProcess, t hostTurn) proto.NodeTerminalSummary {
	local := fmt.Sprintf("proc-%d", p.PID)
	key := local
	if t.id != "" {
		key = t.source + "/" + p.Agent + "/" + t.id
		local = "proc-" + proto.SHA256Hex([]byte(key))[:20]
	}
	digest := proto.SHA256Hex([]byte(key))[:8]
	title := p.Agent + " · " + digest
	switch t.source {
	case "t3_code":
		title = "T3 Code · " + title
	case "pa_wal":
		title = "PA · " + digest
	}
	activity := map[string]string{"working": "工作中", "blocked": "等待确认", "idle": "待命"}[t.status]
	agent := p.Agent
	labels := map[string]string{carrierLabelKey: "process", controlLabelKey: "observe_only", sourceLabelKey: t.source}
	if t.source == "t3_code" && t.id != "" && t.t3Home != "" && b.opts.ResolveT3Binary != nil {
		if bin := b.opts.ResolveT3Binary(t.t3Home); bin != "" {
			b.setT3Target(local, t3ControlTarget{bin: bin, home: t.t3Home, threadID: t.id})
			labels = map[string]string{carrierLabelKey: "t3_code", sourceLabelKey: t.source}
		}
	}
	return proto.NodeTerminalSummary{
		Local: local, Origin: proto.TerminalOrigin{Kind: "external"}, State: liveStateFromFields(true, int(p.PID), nil, nil, ""),
		Title: title, Argv: []string{}, Labels: labels,
		Cols: 80, Rows: 24, Agent: &agent, AgentStatus: t.status, CurrentActivity: activityPtr(activity),
	}
}

func (b *ObserveBackend) execT3RPC(ctx context.Context, local string, target t3ControlTarget, cmd proto.BridgeRpcCommand) (*proto.BridgeRpcResult, *proto.BridgeRpcError) {
	if cmd.Method != "terminal.send" {
		return nil, rpcErr(409, "unsupported_method", "t3_code thread supports terminal.send only")
	}
	text := strings.TrimSpace(cmd.Text)
	if text == "" {
		return nil, rpcErr(400, "invalid_params", "terminal.send requires non-empty text")
	}
	runCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	c := exec.CommandContext(runCtx, target.bin, "thread", "send", "--base-dir", target.home, target.threadID, "-")
	c.Stdin = strings.NewReader(text)
	var stderr bytes.Buffer
	c.Stderr = &stderr
	if err := c.Run(); err != nil {
		detail := strings.TrimSpace(agentobs.RedactString(stderr.String()))
		if detail == "" {
			detail = agentobs.RedactString(err.Error())
		}
		return nil, rpcErr(502, "t3_send_failed", agentobs.TruncateUTF8(detail, 240))
	}
	turn := b.tmuxTurn.Add(1)
	return &proto.BridgeRpcResult{Method: "terminal.send", Terminal: local, Turn: &turn}, nil
}

func snapshotT3Thread(ctx context.Context, s proto.NodeTerminalSummary, target t3ControlTarget) *proto.RemoteRawSnapshot {
	runCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	c := exec.CommandContext(runCtx, target.bin, "thread", "show", "--base-dir", target.home, "--messages", "6", target.threadID)
	out, err := c.Output()
	txt := ""
	if err == nil && len(bytes.TrimSpace(out)) > 0 {
		txt = agentobs.TruncateUTF8(agentobs.RedactString(string(out)), 32<<10)
	} else {
		txt = s.Title + "\n" + s.Labels[sourceLabelKey] + " · " + s.AgentStatus + " · 可发送消息"
	}
	return &proto.RemoteRawSnapshot{Local: s.Local, Origin: s.Origin, State: s.State, Cols: s.Cols, Rows: s.Rows,
		Title: &s.Title, RawText: &txt, How: ptrStr("t3_code"), Complete: false, Agent: s.Agent, AgentStatus: s.AgentStatus}
}

// Process snapshots contain only the same closed metadata as inventory. In
// particular, neither shell arguments nor raw provider transcripts are safe.
func snapshotProc(s proto.NodeTerminalSummary) *proto.RemoteRawSnapshot {
	txt := s.Title + "\n" + s.Labels[sourceLabelKey] + " · " + s.AgentStatus + " · 只读"
	return &proto.RemoteRawSnapshot{Local: s.Local, Origin: s.Origin, State: s.State, Cols: s.Cols, Rows: s.Rows,
		Title: &s.Title, RawText: &txt, How: ptrStr("process"), Complete: false, Agent: s.Agent, AgentStatus: s.AgentStatus}
}

func hostProcessSource(agent string, fromT3, headless bool) string {
	if agent == "pa" {
		return "pa_wal"
	}
	if fromT3 {
		return "t3_code"
	}
	if headless {
		switch agent {
		case "claude":
			return "claude_stream"
		case "codex":
			return "codex_app_server"
		}
	}
	return agent + "_cli"
}

func (b *ObserveBackend) boundTurns(ctx context.Context, p HostProcess, fromT3, headless bool) []hostTurn {
	if b.procRoot == "" {
		return nil
	}
	dir := filepath.Join(b.procRoot, strconv.Itoa(int(p.PID)))
	source := hostProcessSource(p.Agent, fromT3, headless)
	switch p.Agent {
	case "codex", "pa":
		return openFileTurns(ctx, b.procRoot, dir, p.PID, p.Agent, source)
	case "claude", "agy", "antigravity":
		env := processPaths(ctx, b.procRoot, dir, p.PID)
		if fromT3 && headless {
			home, id := env["T3CODE_HOME"], env["T3CODE_THREAD_ID"]
			if filepath.IsAbs(home) && id != "" {
				logPath := filepath.Join(home, "userdata", "logs", "provider", t3ProviderLogName(id))
				maxAge := transcriptFreshWindow
				if p.Agent != "claude" {
					// Antigravity ACP only logs request start/finish; a single prompt can run >10m silently.
					maxAge = 0
				}
				tail := readFileTail(logPath, maxAge, 128<<10)
				if status := t3TurnStatus(tail, id, p.Agent); status != "" {
					return []hostTurn{{source: source, id: id, status: status, t3Home: home}}
				}
			}
		}
		if p.Agent == "claude" && p.Cwd != "" {
			id := claudeSessionArg(p.Argv)
			config := env["CLAUDE_CONFIG_DIR"]
			if config == "" && env["HOME"] != "" {
				config = filepath.Join(env["HOME"], ".claude")
			}
			if id != "" && filepath.IsAbs(config) {
				tail := readTurnTail(filepath.Join(config, "projects", claudeProjectSlug(p.Cwd), id+".jsonl"))
				if status, _ := parseTranscriptActivity("claude", tail); status != "" {
					return []hostTurn{{source: source, id: id, status: status}}
				}
			}
		}
	}
	return nil
}

// t3ProviderLogName mirrors T3 Code's provider log naming:
// lowercase [a-z0-9._-] with non-matching runs collapsed to '-', trimmed of
// leading/trailing '-', and truncated at 80 chars + '-' + sha256(id)[:16].
func t3ProviderLogName(threadID string) string {
	var b strings.Builder
	b.Grow(len(threadID))
	prevDash := true
	for i := 0; i < len(threadID); i++ {
		c := threadID[i]
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		if (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-' {
			b.WriteByte(c)
			prevDash = false
		} else if !prevDash {
			b.WriteByte('-')
			prevDash = true
		}
	}
	slug := strings.Trim(b.String(), "-")
	if len(slug) > 80 {
		slug = strings.TrimRight(slug[:80], "-") + "-" + proto.SHA256Hex([]byte(threadID))[:16]
	}
	return "events." + slug + ".log"
}

func claudeSessionArg(args []string) string {
	for i, a := range args {
		name, value, ok := strings.Cut(a, "=")
		if name != "--session-id" && name != "--resume" && name != "-r" {
			continue
		}
		if !ok && i+1 < len(args) {
			value = args[i+1]
		}
		if proto.IsSafeLocalTerminal(value) {
			return value
		}
	}
	return ""
}

func processPaths(ctx context.Context, procRoot, dir string, pid uint32) map[string]string {
	paths := map[string]string{}
	f, err := os.Open(filepath.Join(dir, "environ"))
	if err == nil {
		defer f.Close()
		data, _ := io.ReadAll(io.LimitReader(f, 128<<10))
		for _, pair := range bytes.Split(data, []byte{0}) {
			k, v, _ := bytes.Cut(pair, []byte{'='})
			switch string(k) {
			case "HOME", "CLAUDE_CONFIG_DIR", "T3CODE_HOME", "T3CODE_THREAD_ID":
				paths[string(k)] = string(v)
			}
		}
		return paths
	}
	if runtime.GOOS == "darwin" && procRoot == "/proc" && pid > 0 {
		cCtx, cancel := context.WithTimeout(ctx, 500*time.Millisecond)
		defer cancel()
		if out, err := exec.CommandContext(cCtx, "ps", "eww", "-p", strconv.FormatUint(uint64(pid), 10), "-o", "command=").Output(); err == nil {
			return parseDarwinPsEnv(string(out))
		}
	}
	return paths
}

func isEnvKey(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || c == '_' || (i > 0 && c >= '0' && c <= '9')) {
			return false
		}
	}
	return true
}

func parseDarwinPsEnv(line string) map[string]string {
	paths := map[string]string{}
	var curKey string
	var curVal strings.Builder
	flush := func() {
		switch curKey {
		case "HOME", "CLAUDE_CONFIG_DIR", "T3CODE_HOME", "T3CODE_THREAD_ID":
			paths[curKey] = strings.TrimSpace(curVal.String())
		}
		curKey = ""
		curVal.Reset()
	}
	for _, tok := range strings.Fields(line) {
		if k, v, ok := strings.Cut(tok, "="); ok && isEnvKey(k) {
			flush()
			curKey = k
			curVal.WriteString(v)
			continue
		}
		if curKey != "" {
			curVal.WriteByte(' ')
			curVal.WriteString(tok)
		}
	}
	flush()
	return paths
}

func parseLsofPaths(out string) []string {
	var paths []string
	for _, line := range strings.Split(out, "\n") {
		if len(line) > 2 && line[0] == 'n' && line[1] == '/' {
			paths = append(paths, line[1:])
		}
	}
	return paths
}

// Match only files actually held by this process. A shared cwd or the newest
// rollout in a user's home says nothing about a particular app-server.
func openFileTurns(ctx context.Context, procRoot, dir string, pid uint32, agent, source string) []hostTurn {
	var candidates []string
	fdDir := filepath.Join(dir, "fd")
	if f, err := os.Open(fdDir); err == nil {
		names, _ := f.Readdirnames(1024)
		f.Close()
		for _, name := range names {
			fd := filepath.Join(fdDir, name)
			path, err := os.Readlink(fd)
			if err != nil {
				continue
			}
			if info, err := os.Stat(fd); err != nil || !info.Mode().IsRegular() {
				continue
			}
			candidates = append(candidates, path)
		}
	} else if runtime.GOOS == "darwin" && procRoot == "/proc" && pid > 0 {
		cCtx, cancel := context.WithTimeout(ctx, 500*time.Millisecond)
		defer cancel()
		if out, err := exec.CommandContext(cCtx, "lsof", "-Fn", "-p", strconv.FormatUint(uint64(pid), 10)).Output(); err == nil {
			candidates = parseLsofPaths(string(out))
		}
	}
	return turnsFromOpenPaths(candidates, agent, source)
}

func turnsFromOpenPaths(candidates []string, agent, source string) []hostTurn {
	seenPaths := map[string]bool{}
	var out []hostTurn
	for _, path := range candidates {
		if seenPaths[path] {
			continue
		}
		base := filepath.Base(path)
		if agent == "pa" && base != "events.wal.jsonl" || agent == "codex" && (!strings.HasPrefix(base, "rollout-") || !strings.HasSuffix(base, ".jsonl")) {
			continue
		}
		if info, err := os.Stat(path); err != nil || !info.Mode().IsRegular() {
			continue
		}
		seenPaths[path] = true
		tail := readTurnTail(path)
		if agent == "pa" {
			return paTurns(tail)
		}
		if status, _ := parseTranscriptActivity(agent, tail); status != "" {
			out = append(out, hostTurn{source: source, id: base, status: status})
			if len(out) >= proto.MaxTerminalsPerPush {
				break
			}
		}
	}
	return out
}

func readTurnTail(path string) string {
	return readFileTail(path, transcriptFreshWindow, 128<<10)
}

func t3TurnStatus(tail, thread, agent string) string {
	lines := strings.Split(tail, "\n")
	if agent == "claude" {
		for i := len(lines) - 1; i >= 0; i-- {
			line := lines[i]
			start := strings.IndexByte(line, '{')
			if start < 0 {
				continue
			}
			var e struct {
				Provider string
				Event    struct {
					Payload struct {
						Type, Subtype, Status string
						Message               struct{ Content json.RawMessage }
					}
				}
			}
			if json.Unmarshal([]byte(line[start:]), &e) != nil || e.Provider != "claudeAgent" {
				continue
			}
			p := e.Event.Payload
			switch p.Type {
			case "query.close", "result":
				return "idle"
			case "assistant":
				var blocks []struct{ Type, Name string }
				if json.Unmarshal(p.Message.Content, &blocks) == nil {
					for j := len(blocks) - 1; j >= 0; j-- {
						if blocks[j].Type == "tool_use" && strings.EqualFold(blocks[j].Name, "AskUserQuestion") {
							return "blocked"
						}
					}
				}
				return "working"
			case "query.open", "prompt.offer", "stream_event", "user", "tool_progress":
				return "working"
			case "system":
				if p.Status == "requesting" || p.Subtype == "api_retry" || p.Subtype == "task_started" || p.Subtype == "task_updated" {
					return "working"
				}
			}
		}
		return ""
	}

	// Antigravity ACP: track in-flight session/prompt count forward so steered
	// nested prompts (started -> started -> succeeded) remain working until the
	// outer prompt finishes. Lifecycle requests reset the counter.
	seen := false
	inFlight := 0
	for _, line := range lines {
		start := strings.IndexByte(line, '{')
		if start < 0 {
			continue
		}
		var e struct {
			Event struct {
				Provider, ThreadID, Kind string
				Payload                  struct{ Method, Status string }
			}
		}
		if json.Unmarshal([]byte(line[start:]), &e) != nil {
			continue
		}
		if e.Event.Provider != "antigravity" || e.Event.ThreadID != thread || e.Event.Kind != "request" {
			continue
		}
		p := e.Event.Payload
		switch p.Method {
		case "initialize", "session/new", "session/resume", "session/close", "session/cancel":
			seen = true
			inFlight = 0
		case "session/prompt":
			seen = true
			if p.Status == "started" {
				inFlight++
			} else if inFlight > 0 {
				inFlight--
			}
		}
	}
	if !seen {
		return ""
	}
	if inFlight > 0 {
		return "working"
	}
	return "idle"
}

func paTurns(tail string) []hostTurn {
	states := map[string]string{}
	for line := range strings.SplitSeq(tail, "\n") {
		var r struct {
			Kind  string
			Event struct {
				Kind    string
				Session string `json:"session_id"`
				At      int64  `json:"at_ms"`
			}
		}
		if json.Unmarshal([]byte(line), &r) != nil || r.Kind != "stream_event_appended" || r.Event.Session == "" {
			continue
		}
		e := r.Event
		if age := time.Since(time.UnixMilli(e.At)); age < -time.Minute || age > transcriptFreshWindow {
			continue
		}
		switch e.Kind {
		case "turn.delta":
			states[e.Session] = "working"
		case "approval.requested":
			states[e.Session] = "blocked"
		case "turn.done", "approval.resolved":
			delete(states, e.Session)
		}
	}
	ids := make([]string, 0, len(states))
	for id := range states {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	out := make([]hostTurn, 0, len(ids))
	for _, id := range ids {
		out = append(out, hostTurn{source: "pa_wal", id: id, status: states[id]})
	}
	return out
}
