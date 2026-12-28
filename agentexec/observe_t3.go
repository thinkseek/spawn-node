package agentexec

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/thinkseek/spawn-node/agentobs"
	"github.com/thinkseek/spawn-node/proto"
)

const (
	t3ShowMessages                    = "50"
	t3ListCacheTTL                    = 3 * time.Second
	t3AttachPollInterval              = 1500 * time.Millisecond
	t3MaxListedThreads                = 48
	t3SnapshotRawTextWithJSONMaxBytes = 24 * 1024
	t3ModelLabelKey                   = "spawn.t3_model"
	t3ThreadLabelKey                  = "spawn.t3_thread"
)

type t3ListCacheEntry struct {
	fetchedAt time.Time
	threads   []t3ThreadEntry
}

type t3ThreadEntry struct {
	ThreadID               string `json:"threadId"`
	Title                  string `json:"title"`
	Status                 string `json:"status"`
	ActivityRunStatus      string `json:"activityRunStatus,omitempty"`
	RunningSubagentCount   int    `json:"runningSubagentCount,omitempty"`
	AwaitedBackgroundTasks int    `json:"awaitedBackgroundTasks,omitempty"`
	BackgroundTaskSummary  string `json:"backgroundTaskSummary,omitempty"`
	BlockedOnThreadWait    bool   `json:"blockedOnThreadWait,omitempty"`
	LatestVisiblePreview   string `json:"latestVisiblePreview,omitempty"`
	ProviderInstanceID     string `json:"providerInstanceId"`
	Model                  string `json:"model"`
	Branch                 string `json:"branch,omitempty"`
	WorktreePath           string `json:"worktreePath,omitempty"`
	RuntimeMode            string `json:"runtimeMode,omitempty"`
	InteractionMode        string `json:"interactionMode,omitempty"`
	ActiveRunID            string `json:"activeRunId,omitempty"`
	ActiveRunStartedAt     string `json:"activeRunStartedAt,omitempty"`
	LastError              string `json:"lastError,omitempty"`
	WaitingForInput        bool   `json:"waitingForInput"`
	Settled                bool   `json:"settled"`
	Archived               bool   `json:"archived"`
	ItemCount              int    `json:"itemCount"`
	UpdatedAt              string `json:"updatedAt"`
}

type t3MessageAttachment struct {
	Name     string `json:"name,omitempty"`
	Kind     string `json:"kind,omitempty"`
	MimeType string `json:"mime_type,omitempty"`
}

type t3WireAttachment struct {
	Name     string `json:"name,omitempty"`
	Type     string `json:"type,omitempty"`
	Kind     string `json:"kind,omitempty"`
	MimeType string `json:"mimeType,omitempty"`
}

type t3ThreadMessage struct {
	ID                  string             `json:"id,omitempty"`
	Role                string             `json:"role"`
	Kind                string             `json:"kind,omitempty"`
	Title               string             `json:"title,omitempty"`
	RunID               string             `json:"runId,omitempty"`
	Text                string             `json:"text"`
	Streaming           bool               `json:"streaming,omitempty"`
	CreatedAt           string             `json:"createdAt,omitempty"`
	UpdatedAt           string             `json:"updatedAt,omitempty"`
	CreatedBy           string             `json:"createdBy,omitempty"`
	CreationSource      string             `json:"creationSource,omitempty"`
	Notification        json.RawMessage    `json:"notification,omitempty"`
	DelegatedCompletion json.RawMessage    `json:"delegatedCompletion,omitempty"`
	ScheduledTaskID     *string            `json:"scheduledTaskId,omitempty"`
	Attachments         []t3WireAttachment `json:"attachments,omitempty"`
}

type t3WorkItem struct {
	ID          string `json:"id,omitempty"`
	RunID       string `json:"run_id,omitempty"`
	Type        string `json:"type"`
	Status      string `json:"status,omitempty"`
	Title       string `json:"title,omitempty"`
	ToolName    string `json:"tool_name,omitempty"`
	Command     string `json:"command,omitempty"`
	FilePath    string `json:"file_path,omitempty"`
	Additions   int    `json:"additions,omitempty"`
	Deletions   int    `json:"deletions,omitempty"`
	ExitCode    *int   `json:"exit_code,omitempty"`
	Detail      string `json:"detail,omitempty"`
	StartedAt   string `json:"started_at,omitempty"`
	CompletedAt string `json:"completed_at,omitempty"`
}

type t3PlanStep struct {
	ID     string `json:"id,omitempty"`
	Text   string `json:"text"`
	Status string `json:"status,omitempty"`
}

type t3Plan struct {
	ID       string       `json:"id,omitempty"`
	RunID    string       `json:"run_id,omitempty"`
	Kind     string       `json:"kind"`
	Status   string       `json:"status,omitempty"`
	Title    string       `json:"title,omitempty"`
	Markdown string       `json:"markdown,omitempty"`
	Steps    []t3PlanStep `json:"steps,omitempty"`
}

type t3TurnDiffFile struct {
	Path      string `json:"path"`
	Additions int    `json:"additions,omitempty"`
	Deletions int    `json:"deletions,omitempty"`
}

type t3TurnDiff struct {
	RunID      string           `json:"run_id,omitempty"`
	FilesCount int              `json:"files_count,omitempty"`
	Additions  int              `json:"additions,omitempty"`
	Deletions  int              `json:"deletions,omitempty"`
	Files      []t3TurnDiffFile `json:"files,omitempty"`
}

type t3ApprovalOption struct {
	Decision string `json:"decision"`
	Label    string `json:"label"`
	Warning  string `json:"warning,omitempty"`
}

type t3UserInputOption struct {
	Label       string `json:"label"`
	Description string `json:"description,omitempty"`
	Value       string `json:"value,omitempty"`
}

type t3UserInputQuestion struct {
	ID                string              `json:"id"`
	Header            string              `json:"header,omitempty"`
	Question          string              `json:"question"`
	Options           []t3UserInputOption `json:"options,omitempty"`
	MultiSelect       bool                `json:"multi_select,omitempty"`
	AllowCustomAnswer bool                `json:"allow_custom_answer,omitempty"`
}

type t3PendingRequest struct {
	ID        string                `json:"id"`
	Kind      string                `json:"kind"`
	Prompt    string                `json:"prompt,omitempty"`
	Reason    string                `json:"reason,omitempty"`
	Options   []t3ApprovalOption    `json:"options,omitempty"`
	Questions []t3UserInputQuestion `json:"questions,omitempty"`
}

type t3ThreadShowResponse struct {
	Thread          t3ThreadEntry      `json:"thread"`
	Messages        []t3ThreadMessage  `json:"messages"`
	WorkItems       []t3WorkItem       `json:"work_items,omitempty"`
	Plans           []t3Plan           `json:"plans,omitempty"`
	TurnDiffs       []t3TurnDiff       `json:"turn_diffs,omitempty"`
	PendingRequests []t3PendingRequest `json:"pending_requests,omitempty"`
	LiveActivity    string             `json:"live_activity,omitempty"`
	OmittedMessages int                `json:"omitted_messages,omitempty"`
	Error           *string            `json:"error"`
}

func defaultRunT3Command(ctx context.Context, bin string, args []string, stdin string) ([]byte, error) {
	c := exec.CommandContext(ctx, bin, args...)
	if stdin != "" {
		c.Stdin = strings.NewReader(stdin)
	}
	var stdout, stderr bytes.Buffer
	c.Stdout = &stdout
	c.Stderr = &stderr
	if err := c.Run(); err != nil {
		detail := strings.TrimSpace(agentobs.RedactString(stderr.String()))
		if detail == "" {
			detail = agentobs.RedactString(err.Error())
		}
		return stdout.Bytes(), errors.New(detail)
	}
	return stdout.Bytes(), nil
}

func (b *ObserveBackend) runT3(ctx context.Context, bin string, args []string, stdin string) ([]byte, error) {
	if b.opts.RunT3Command != nil {
		return b.opts.RunT3Command(ctx, bin, args, stdin)
	}
	return defaultRunT3Command(ctx, bin, args, stdin)
}

func t3ProviderToAgent(provider string) string {
	switch strings.ToLower(strings.TrimSpace(provider)) {
	case "codex":
		return "codex"
	case "claudeagent", "ccr", "arkplan", "claude":
		return "claude"
	case "agy", "antigravity", "ano":
		return "agy"
	default:
		return "t3_code"
	}
}

func isT3EntryActive(th t3ThreadEntry) bool {
	return th.WaitingForInput ||
		th.ActiveRunID != "" ||
		isActiveT3RunStatus(th.ActivityRunStatus) ||
		isActiveT3RunStatus(th.Status) ||
		th.RunningSubagentCount > 0 ||
		th.AwaitedBackgroundTasks > 0 ||
		th.BlockedOnThreadWait
}

func t3EntryToAgentStatus(th t3ThreadEntry) (string, string) {
	if th.WaitingForInput {
		return "blocked", "等待确认"
	}
	st := strings.ToLower(strings.TrimSpace(th.Status))
	if th.ActiveRunID != "" || isActiveT3RunStatus(th.ActivityRunStatus) {
		return "working", cmp.Or(t3Scrub(th.BackgroundTaskSummary, 96), "工作中")
	}
	if th.RunningSubagentCount > 0 {
		return "working", fmt.Sprintf("%d 个子代理运行中", th.RunningSubagentCount)
	}
	if th.AwaitedBackgroundTasks > 0 || th.BlockedOnThreadWait {
		if sum := t3Scrub(th.BackgroundTaskSummary, 84); sum != "" {
			return "working", "等待后台任务: " + sum
		}
		return "working", "等待后台任务"
	}
	if isActiveT3RunStatus(st) && st != "waiting" {
		return "working", cmp.Or(t3Scrub(th.BackgroundTaskSummary, 96), "工作中")
	}
	if st == "waiting" {
		return "working", "等待后台任务"
	}
	if st == "failed" {
		return "blocked", cmp.Or(t3Scrub(th.LastError, 96), "执行失败")
	}
	return "idle", cmp.Or(t3Scrub(th.LatestVisiblePreview, 96), "待命")
}

func t3StatusToAgentStatus(status string, waitingForInput bool) (string, string) {
	if waitingForInput {
		return "blocked", "等待确认"
	}
	switch strings.ToLower(strings.TrimSpace(status)) {
	case "preparing", "queued", "starting", "running", "working", "in_progress":
		return "working", "工作中"
	case "waiting":
		return "working", "等待后台任务"
	case "failed":
		return "blocked", "执行失败"
	default:
		return "idle", "待命"
	}
}

func t3LocalAddress(agent, threadID string) string {
	key := "t3_code/" + agent + "/" + threadID
	return "proc-" + proto.SHA256Hex([]byte(key))[:20]
}

func defaultDiscoverT3Homes() []string {
	var out []string
	seen := map[string]bool{}
	add := func(dir string) {
		dir = strings.TrimSpace(dir)
		if !filepath.IsAbs(dir) || seen[dir] {
			return
		}
		seen[dir] = true
		out = append(out, dir)
	}
	add(os.Getenv("T3CODE_HOME"))
	if uh, err := os.UserHomeDir(); err == nil {
		add(filepath.Join(uh, ".t3"))
	}
	return out
}

// discoverT3Catalog enumerates active/unsettled T3 Code threads across running
// local `t3` daemons so idle, waiting, and Codex threads also surface with real
// titles and full bidirectional control.
func (b *ObserveBackend) discoverT3Catalog(ctx context.Context, procs []HostProcess, t3PIDs map[uint32]bool) ([]proto.NodeTerminalSummary, map[string]bool, map[string]bool) {
	coveredHomes := map[string]bool{}
	coveredIDs := map[string]bool{}
	if b.opts.ResolveT3Binary == nil {
		return nil, coveredHomes, coveredIDs
	}

	type homeInfo struct {
		pid  uint32
		bin  string
		dirs []string
	}
	homes := map[string]*homeInfo{}
	addDir := func(hi *homeInfo, d string) {
		if !filepath.IsAbs(d) || len(hi.dirs) >= 4 {
			return
		}
		for _, prev := range hi.dirs {
			if prev == d {
				return
			}
		}
		hi.dirs = append(hi.dirs, d)
	}

	if len(t3PIDs) > 0 && b.procRoot != "" {
		parents := make(map[uint32]uint32, len(procs))
		for _, p := range procs {
			parents[p.PID] = p.PPID
		}
		for _, p := range procs {
			if !t3PIDs[p.PID] {
				continue
			}
			env := processPaths(ctx, b.procRoot, filepath.Join(b.procRoot, strconv.Itoa(int(p.PID))), p.PID)
			home := env["T3CODE_HOME"]
			if home == "" && filepath.IsAbs(env["HOME"]) {
				home = filepath.Join(env["HOME"], ".t3")
			}
			if !filepath.IsAbs(home) {
				continue
			}
			bin := b.opts.ResolveT3Binary(home)
			if bin == "" {
				continue
			}
			hi := homes[home]
			if hi == nil {
				hi = &homeInfo{pid: p.PID, bin: bin}
				homes[home] = hi
			}
			addDir(hi, env["HOME"])
			addDir(hi, p.Cwd)
		}
		// Also inspect child processes of t3 for their T3CODE_HOME and project Cwd.
		for _, p := range procs {
			if t3PIDs[p.PID] || p.PID == 0 {
				continue
			}
			fromT3 := false
			for i, pid := 0, p.PPID; i < 64 && pid > 1; i, pid = i+1, parents[pid] {
				if t3PIDs[pid] {
					fromT3 = true
					break
				}
			}
			if !fromT3 {
				continue
			}
			env := processPaths(ctx, b.procRoot, filepath.Join(b.procRoot, strconv.Itoa(int(p.PID))), p.PID)
			home := env["T3CODE_HOME"]
			if home == "" && filepath.IsAbs(env["HOME"]) {
				home = filepath.Join(env["HOME"], ".t3")
			}
			if !filepath.IsAbs(home) {
				continue
			}
			bin := b.opts.ResolveT3Binary(home)
			if bin == "" {
				continue
			}
			hi := homes[home]
			if hi == nil {
				hi = &homeInfo{pid: p.PPID, bin: bin}
				homes[home] = hi
			}
			addDir(hi, p.Cwd)
			addDir(hi, env["HOME"])
		}
	}
	// Cross-platform fallback (macOS / proc-less hosts): probe configured T3 homes
	// directly via server-runtime.json.
	if b.opts.DiscoverT3Homes != nil {
		for _, home := range b.opts.DiscoverT3Homes() {
			if _, exists := homes[home]; exists || !filepath.IsAbs(home) {
				continue
			}
			if rt, ok := readT3ServerRuntime(home); ok {
				if bin := b.opts.ResolveT3Binary(home); bin != "" {
					homes[home] = &homeInfo{pid: uint32(rt.PID), bin: bin}
				}
			}
		}
	}

	var out []proto.NodeTerminalSummary
	for home, hi := range homes {
		var threads []t3ThreadEntry
		var ok bool
		if wsThreads, wsErr := b.t3WSClientFor(home, hi.bin).ListThreads(ctx); wsErr == nil {
			threads, ok = wsThreads, true
		} else {
			threads, ok = b.listT3ThreadsCached(ctx, hi.bin, home, hi.dirs)
		}
		if !ok {
			continue
		}
		coveredHomes[home] = true
		added := 0
		for _, th := range threads {
			if th.ThreadID == "" || th.Archived {
				continue
			}
			active := isT3EntryActive(th)
			if th.Settled && !active {
				continue
			}
			if coveredIDs[th.ThreadID] {
				continue
			}
			coveredIDs[th.ThreadID] = true
			agent := t3ProviderToAgent(th.ProviderInstanceID)
			local := t3LocalAddress(agent, th.ThreadID)
			agentStatus, activity := t3EntryToAgentStatus(th)
			title := strings.TrimSpace(th.Title)
			if title == "" {
				title = agent + " · " + proto.SHA256Hex([]byte(th.ThreadID))[:8]
			}
			fullTitle := "T3 Code · " + title
			labels := map[string]string{
				carrierLabelKey:  "t3_code",
				sourceLabelKey:   "t3_code",
				t3ThreadLabelKey: th.ThreadID,
			}
			if th.Model != "" {
				if th.ProviderInstanceID != "" {
					labels[t3ModelLabelKey] = th.ProviderInstanceID + "/" + th.Model
				} else {
					labels[t3ModelLabelKey] = th.Model
				}
			}
			b.setT3Target(local, t3ControlTarget{bin: hi.bin, home: home, threadID: th.ThreadID, title: fullTitle, agent: agent})
			var preview []string
			if th.BackgroundTaskSummary != "" && (th.AwaitedBackgroundTasks > 0 || th.BlockedOnThreadWait) {
				preview = append(preview, t3Scrub(th.BackgroundTaskSummary, 96))
			} else if th.RunningSubagentCount > 0 {
				preview = append(preview, fmt.Sprintf("%d 个子代理运行中", th.RunningSubagentCount))
			}
			if th.LatestVisiblePreview != "" {
				preview = append(preview, t3Scrub(th.LatestVisiblePreview, 96))
			}
			agentCopy := agent
			out = append(out, proto.NodeTerminalSummary{
				Local: local, Origin: proto.TerminalOrigin{Kind: "external"},
				State: liveStateFromFields(true, int(hi.pid), nil, nil, ""),
				Cwd:   th.WorktreePath, Title: fullTitle, Argv: []string{}, Labels: labels,
				Cols: 120, Rows: 40, Agent: &agentCopy, AgentStatus: agentStatus,
				CurrentActivity: activityPtr(activity),
				ScreenPreview:   preview,
			})
			added++
			if added >= t3MaxListedThreads {
				break
			}
		}
	}
	return out, coveredHomes, coveredIDs
}

func (b *ObserveBackend) invalidateT3ListCache(home string) {
	b.t3ListMu.Lock()
	if b.t3ListCache != nil {
		delete(b.t3ListCache, home)
	}
	b.t3ListMu.Unlock()
}

func (b *ObserveBackend) listT3ThreadsCached(ctx context.Context, bin, home string, dirs []string) ([]t3ThreadEntry, bool) {
	b.t3ListMu.Lock()
	if b.t3ListCache != nil {
		if ent, ok := b.t3ListCache[home]; ok && time.Since(ent.fetchedAt) < t3ListCacheTTL {
			b.t3ListMu.Unlock()
			return ent.threads, true
		}
	}
	b.t3ListMu.Unlock()

	seen := map[string]bool{}
	var combined []t3ThreadEntry
	anyOK := false
	for _, dir := range dirs {
		runCtx, cancel := context.WithTimeout(ctx, 4*time.Second)
		out, err := b.runT3(runCtx, bin, []string{"thread", "list", "--base-dir", home, "--project", dir, "--json"}, "")
		cancel()
		if err != nil {
			continue
		}
		var rows []t3ThreadEntry
		if json.Unmarshal(bytes.TrimSpace(out), &rows) != nil {
			continue
		}
		anyOK = true
		for _, r := range rows {
			if r.ThreadID != "" && !seen[r.ThreadID] {
				seen[r.ThreadID] = true
				combined = append(combined, r)
			}
		}
	}
	if !anyOK {
		return nil, false
	}
	b.t3ListMu.Lock()
	if b.t3ListCache == nil {
		b.t3ListCache = map[string]t3ListCacheEntry{}
	}
	b.t3ListCache[home] = t3ListCacheEntry{fetchedAt: time.Now(), threads: combined}
	b.t3ListMu.Unlock()
	return combined, true
}

func (b *ObserveBackend) formatT3ShowResponse(resp t3ThreadShowResponse, target t3ControlTarget, fallbackTitle, fallbackStatus string) (string, string, string) {
	var sb strings.Builder
	title := strings.TrimSpace(resp.Thread.Title)
	if title == "" {
		title = fallbackTitle
	}
	status := strings.TrimSpace(resp.Thread.Status)
	if status == "" {
		status = fallbackStatus
	}
	fmt.Fprintf(&sb, "═══ T3 Code · %s ═══\n", title)
	meta := make([]string, 0, 4)
	if resp.Thread.Model != "" {
		if resp.Thread.ProviderInstanceID != "" {
			meta = append(meta, "模型: "+resp.Thread.ProviderInstanceID+"/"+resp.Thread.Model)
		} else {
			meta = append(meta, "模型: "+resp.Thread.Model)
		}
	}
	meta = append(meta, "状态: "+status)
	if resp.Thread.ItemCount > 0 {
		meta = append(meta, fmt.Sprintf("条目: %d", resp.Thread.ItemCount))
	}
	if resp.Thread.UpdatedAt != "" {
		meta = append(meta, "更新: "+resp.Thread.UpdatedAt)
	}
	sb.WriteString(strings.Join(meta, "  ·  ") + "\n")
	if resp.Error != nil && strings.TrimSpace(*resp.Error) != "" {
		sb.WriteString("错误: " + strings.TrimSpace(*resp.Error) + "\n")
	}
	sb.WriteString("────────────────────────────────────────\n")
	for _, m := range resp.Messages {
		role := m.Role
		switch role {
		case "user":
			role = "用户"
		case "assistant":
			role = "助手"
		case "system":
			role = "系统"
		}
		text := strings.TrimSpace(m.Text)
		if text == "" {
			continue
		}
		fmt.Fprintf(&sb, "\n[%s]\n%s\n", role, text)
	}
	for _, pr := range resp.PendingRequests {
		if pr.Prompt != "" {
			fmt.Fprintf(&sb, "\n[系统]\n[待确认 · %s] %s\n", pr.Kind, pr.Prompt)
		} else if len(pr.Questions) > 0 {
			fmt.Fprintf(&sb, "\n[系统]\n[待回答 · %s] %s\n", pr.Kind, pr.Questions[0].Question)
		}
	}
	if isActiveT3RunStatus(status) && !resp.Thread.WaitingForInput {
		sb.WriteString("\n⏳ 运行中...")
		hint := strings.TrimSpace(resp.LiveActivity)
		if hint == "" {
			hint = t3LatestLogActivity(target.home, target.threadID)
		}
		if hint != "" {
			sb.WriteString(" (" + hint + ")")
		}
		sb.WriteString("\n")
	}
	plain := agentobs.TailUTF8(agentobs.RedactString(sb.String()), proto.MaxSnapshotVTBytes)
	vt := agentobs.TailUTF8(strings.ReplaceAll(strings.ReplaceAll(plain, "\r\n", "\n"), "\n", "\r\n"), proto.MaxSnapshotVTBytes)
	th := resp.Thread
	th.Status = status
	agentStatus, _ := t3EntryToAgentStatus(th)
	return plain, vt, agentStatus
}

func populateT3LiveActivity(resp *t3ThreadShowResponse, target t3ControlTarget, fallbackStatus string) {
	status := strings.TrimSpace(resp.Thread.Status)
	if status == "" {
		status = fallbackStatus
	}
	if !isActiveT3RunStatus(status) && resp.Thread.RunningSubagentCount == 0 && resp.Thread.AwaitedBackgroundTasks == 0 && !resp.Thread.BlockedOnThreadWait {
		return
	}
	if strings.TrimSpace(resp.LiveActivity) != "" {
		return
	}
	for i := len(resp.WorkItems) - 1; i >= 0; i-- {
		wi := resp.WorkItems[i]
		if wi.Status != "running" {
			continue
		}
		act := strings.TrimSpace(wi.Title)
		if act == "" {
			act = strings.TrimSpace(wi.Command)
		}
		if act == "" {
			act = strings.TrimSpace(wi.ToolName)
		}
		if act == "" {
			act = strings.TrimSpace(wi.FilePath)
		}
		if act == "" {
			act = wi.Type
		}
		if act != "" {
			resp.LiveActivity = act
			return
		}
	}
	if resp.Thread.RunningSubagentCount > 0 {
		resp.LiveActivity = fmt.Sprintf("%d 个子代理运行中", resp.Thread.RunningSubagentCount)
		return
	}
	if sum := t3Scrub(resp.Thread.BackgroundTaskSummary, 96); sum != "" {
		resp.LiveActivity = sum
		return
	}
	if hint := t3LatestLogActivity(target.home, target.threadID); hint != "" {
		resp.LiveActivity = hint
	}
}

func (b *ObserveBackend) renderT3Thread(ctx context.Context, target t3ControlTarget, fallbackTitle, fallbackStatus string) (string, string, string, bool) {
	plain, vt, status, _, _, ok := b.renderT3ThreadSnapshot(ctx, target, fallbackTitle, fallbackStatus)
	return plain, vt, status, ok
}

func (b *ObserveBackend) renderT3ThreadSnapshot(ctx context.Context, target t3ControlTarget, fallbackTitle, fallbackStatus string) (string, string, string, *string, *t3ThreadShowResponse, bool) {
	if resp, err := b.t3WSClientFor(target.home, target.bin).GetThreadProjection(ctx, target.threadID); err == nil && (resp.Thread.ThreadID != "" || len(resp.Messages) > 0 || len(resp.PendingRequests) > 0 || len(resp.WorkItems) > 0) {
		populateT3LiveActivity(&resp, target, fallbackStatus)
		plain, vt, status := b.formatT3ShowResponse(resp, target, fallbackTitle, fallbackStatus)
		return plain, vt, status, buildT3SnapshotJSON(resp), &resp, true
	}
	runCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	out, err := b.runT3(runCtx, target.bin, []string{"thread", "show", "--base-dir", target.home, "--messages", t3ShowMessages, "--json", target.threadID}, "")
	if err != nil || len(bytes.TrimSpace(out)) == 0 {
		plain := fallbackTitle + "\n" + "t3_code · " + fallbackStatus + " · 可发送消息"
		vt := agentobs.TailUTF8(strings.ReplaceAll(strings.ReplaceAll(plain, "\r\n", "\n"), "\n", "\r\n"), proto.MaxSnapshotVTBytes)
		return plain, vt, fallbackStatus, nil, nil, false
	}
	trimmed := bytes.TrimSpace(out)
	var resp t3ThreadShowResponse
	if json.Unmarshal(trimmed, &resp) == nil && (resp.Thread.ThreadID != "" || len(resp.Messages) > 0) {
		populateT3LiveActivity(&resp, target, fallbackStatus)
		plain, vt, status := b.formatT3ShowResponse(resp, target, fallbackTitle, fallbackStatus)
		return plain, vt, status, buildT3SnapshotJSON(resp), &resp, true
	}

	// Fallback for plain text output (older t3 versions or mocks).
	plain := agentobs.TailUTF8(agentobs.RedactString(string(out)), proto.MaxSnapshotVTBytes)
	vt := agentobs.TailUTF8(strings.ReplaceAll(strings.ReplaceAll(plain, "\r\n", "\n"), "\n", "\r\n"), proto.MaxSnapshotVTBytes)
	return plain, vt, fallbackStatus, nil, nil, true
}

func t3LatestLogActivity(t3Home, threadID string) string {
	if !filepath.IsAbs(t3Home) || threadID == "" {
		return ""
	}
	logPath := filepath.Join(t3Home, "userdata", "logs", "provider", t3ProviderLogName(threadID))
	tail := readFileTail(logPath, 0, 16<<10)
	lines := strings.Split(strings.TrimSpace(tail), "\n")
	for i := len(lines) - 1; i >= 0; i-- {
		line := lines[i]
		start := strings.IndexByte(line, '{')
		if start < 0 {
			continue
		}
		var e struct {
			ObservedAt string `json:"observedAt"`
			Event      struct {
				Payload struct {
					Method  string `json:"method"`
					Type    string `json:"type"`
					Status  string `json:"status"`
					Subtype string `json:"subtype"`
				} `json:"payload"`
			} `json:"event"`
		}
		if json.Unmarshal([]byte(line[start:]), &e) != nil {
			continue
		}
		p := e.Event.Payload
		label := p.Method
		if label == "" {
			label = p.Type
		}
		if label == "" {
			continue
		}
		if p.Status != "" {
			label += ":" + p.Status
		} else if p.Subtype != "" {
			label += ":" + p.Subtype
		}
		if len(e.ObservedAt) >= 19 {
			return e.ObservedAt[11:19] + "Z " + label
		}
		return label
	}
	return ""
}

func (b *ObserveBackend) snapshotT3Thread(ctx context.Context, s proto.NodeTerminalSummary, target t3ControlTarget) *proto.RemoteRawSnapshot {
	plain, vt, status, t3JSON, resp, ok := b.renderT3ThreadSnapshot(ctx, target, s.Title, s.AgentStatus)
	var rawVT *string
	if t3JSON != nil {
		plain = agentobs.TailUTF8(plain, t3SnapshotRawTextWithJSONMaxBytes)
	} else {
		rawVT = &vt
	}
	snap := &proto.RemoteRawSnapshot{
		Local: s.Local, Origin: s.Origin, State: s.State, Cols: s.Cols, Rows: s.Rows,
		Title: &s.Title, RawVT: rawVT, RawText: &plain, How: ptrStr("t3_code"),
		Complete: ok, Agent: s.Agent, AgentStatus: status, T3JSON: t3JSON,
	}
	fitT3SnapshotFrame(snap, resp)
	return snap
}

// fitT3SnapshotFrame guarantees that the full marshaled snapshot_resp BridgeFrame
// fits cleanly under proto.MaxBridgeWSPayload (256 KiB) even under heavy JSON escaping.
func fitT3SnapshotFrame(snap *proto.RemoteRawSnapshot, resp *t3ThreadShowResponse) {
	if snap == nil {
		return
	}
	maxID := strings.Repeat("x", proto.MaxStreamIDLen)
	frameSize := func() int {
		b, err := json.Marshal(proto.BridgeFrame{Kind: "snapshot_resp", ID: maxID, Snapshot: snap})
		if err != nil {
			return proto.MaxBridgeWSPayload + 1
		}
		return len(b)
	}
	if frameSize() <= proto.MaxBridgeWSPayload {
		return
	}
	if snap.T3JSON != nil {
		for _, rawCap := range []int{8 * 1024, 2 * 1024, 0} {
			if rawCap == 0 {
				snap.RawText = nil
			} else if snap.RawText != nil {
				trimmed := agentobs.TailUTF8(*snap.RawText, rawCap)
				snap.RawText = &trimmed
			}
			if frameSize() <= proto.MaxBridgeWSPayload {
				return
			}
		}
		if resp != nil {
			for _, jsonCap := range []int{88 * 1024, 64 * 1024, 48 * 1024, 32 * 1024, 16 * 1024} {
				snap.T3JSON = buildT3SnapshotJSONWithLimit(*resp, jsonCap)
				if frameSize() <= proto.MaxBridgeWSPayload {
					return
				}
			}
		}
		return
	}
	// Plain-text fallback without t3_json: trim RawVT/RawText proportionally.
	for _, capBytes := range []int{96 * 1024, 64 * 1024, 32 * 1024, 16 * 1024, 8 * 1024} {
		if snap.RawText != nil {
			p := agentobs.TailUTF8(*snap.RawText, capBytes)
			snap.RawText = &p
		}
		if snap.RawVT != nil {
			v := agentobs.TailUTF8(*snap.RawVT, capBytes)
			snap.RawVT = &v
		}
		if frameSize() <= proto.MaxBridgeWSPayload {
			return
		}
	}
	// Final force-fit fallback for worst-case dense JSON-escaping bytes.
	snap.RawVT = nil
	if snap.RawText != nil {
		p := agentobs.TailUTF8(*snap.RawText, 4*1024)
		snap.RawText = &p
	}
}

func (b *ObserveBackend) sendT3Message(ctx context.Context, target t3ControlTarget, text string) error {
	defer b.invalidateT3ListCache(target.home)
	if err := b.t3WSClientFor(target.home, target.bin).SendMessage(ctx, target.threadID, text); err == nil {
		return nil
	}
	runCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	_, err := b.runT3(runCtx, target.bin, []string{"thread", "send", "--base-dir", target.home, target.threadID, "-"}, text)
	return err
}

func (b *ObserveBackend) execT3RPC(ctx context.Context, local string, target t3ControlTarget, cmd proto.BridgeRpcCommand) (*proto.BridgeRpcResult, *proto.BridgeRpcError) {
	switch cmd.Method {
	case "terminal.send":
		text := strings.TrimSpace(cmd.Text)
		if text == "" {
			return nil, rpcErr(400, "invalid_params", "terminal.send requires non-empty text")
		}
		var before string
		if cmd.WaitTimeoutMs != nil && *cmd.WaitTimeoutMs > 0 {
			before, _, _, _ = b.renderT3Thread(ctx, target, target.title, "working")
		}
		if err := b.sendT3Message(ctx, target, text); err != nil {
			return nil, rpcErr(502, "t3_send_failed", agentobs.TruncateUTF8(err.Error(), 240))
		}
		turn := b.tmuxTurn.Add(1)
		if cmd.WaitTimeoutMs != nil && *cmd.WaitTimeoutMs > 0 {
			waitMs := min(*cmd.WaitTimeoutMs, uint64(15000))
			deadline := time.Now().Add(time.Duration(waitMs) * time.Millisecond)
			tk := time.NewTicker(500 * time.Millisecond)
			defer tk.Stop()
			for time.Now().Before(deadline) {
				select {
				case <-ctx.Done():
					return &proto.BridgeRpcResult{Method: "terminal.send", Terminal: local, Status: ptrStr("working"), Turn: &turn, Started: ptrBool(true)}, nil
				case <-tk.C:
					if cur, _, _, ok := b.renderT3Thread(ctx, target, target.title, "working"); ok && cur != before {
						return &proto.BridgeRpcResult{Method: "terminal.send", Terminal: local, Status: ptrStr("working"), Turn: &turn, Started: ptrBool(true)}, nil
					}
				}
			}
		}
		return &proto.BridgeRpcResult{Method: "terminal.send", Terminal: local, Status: ptrStr("working"), Turn: &turn, Started: ptrBool(true)}, nil

	case "terminal.wait":
		ms := uint64(5000)
		if cmd.TimeoutMs != nil {
			ms = min(*cmd.TimeoutMs, uint64(120000))
		}
		check := func() (*proto.BridgeRpcResult, bool) {
			cur, _, status, ok := b.renderT3Thread(ctx, target, target.title, "working")
			turn := b.tmuxTurn.Load()
			if !ok {
				return nil, false
			}
			if cmd.OutputContains != nil {
				if strings.Contains(cur, *cmd.OutputContains) {
					ended := true
					return &proto.BridgeRpcResult{Method: cmd.Method, Terminal: local, Ended: &ended, Reason: "output", Status: &status, Turn: &turn}, true
				}
				return nil, false
			}
			if status != "working" {
				ended := true
				return &proto.BridgeRpcResult{Method: cmd.Method, Terminal: local, Ended: &ended, Reason: "idle", Status: &status, Turn: &turn}, true
			}
			return nil, false
		}
		if res, done := check(); done {
			return res, nil
		}
		deadline := time.Now().Add(time.Duration(ms) * time.Millisecond)
		tk := time.NewTicker(500 * time.Millisecond)
		defer tk.Stop()
		for time.Now().Before(deadline) {
			select {
			case <-ctx.Done():
				ended, turn := false, b.tmuxTurn.Load()
				return &proto.BridgeRpcResult{Method: cmd.Method, Terminal: local, Ended: &ended, Reason: "timeout", Status: ptrStr("working"), Turn: &turn}, nil
			case <-tk.C:
				if res, done := check(); done {
					return res, nil
				}
			}
		}
		ended, turn := false, b.tmuxTurn.Load()
		return &proto.BridgeRpcResult{Method: cmd.Method, Terminal: local, Ended: &ended, Reason: "timeout", Status: ptrStr("working"), Turn: &turn}, nil

	case "terminal.interrupt":
		if err := b.t3WSClientFor(target.home, target.bin).StopThreadWithOptions(ctx, target.threadID, cmd.Force); err != nil {
			return nil, rpcErr(502, "t3_stop_failed", agentobs.TruncateUTF8(err.Error(), 240))
		}
		b.invalidateT3ListCache(target.home)
		return &proto.BridgeRpcResult{Method: "terminal.interrupt", Terminal: local, Outcome: "stopped"}, nil

	case "terminal.respond":
		reqID := strings.TrimSpace(cmd.RequestID)
		if reqID == "" || (strings.TrimSpace(cmd.Decision) == "" && len(cmd.Answers) == 0) {
			return nil, rpcErr(400, "invalid_params", "terminal.respond requires request_id and decision or answers")
		}
		outcome, err := b.t3WSClientFor(target.home, target.bin).RespondRuntimeRequest(ctx, target.threadID, reqID, cmd.Decision, cmd.Feedback, cmd.Answers)
		if err != nil {
			return nil, rpcErr(502, "t3_respond_failed", agentobs.TruncateUTF8(err.Error(), 240))
		}
		b.invalidateT3ListCache(target.home)
		return &proto.BridgeRpcResult{Method: "terminal.respond", RequestID: reqID, Outcome: outcome}, nil

	default:
		return nil, rpcErr(409, "unsupported_method", "t3_code thread supports terminal.send, terminal.interrupt, terminal.respond, and terminal.wait")
	}
}

type t3AttachStream struct {
	b           *ObserveBackend
	local       string
	target      t3ControlTarget
	interactive bool
	emit        func(byte, []byte) bool
	cancel      context.CancelFunc
	mu          sync.Mutex
	lineBuf     strings.Builder
}

func (s *t3AttachStream) Credit(uint32) error { return nil }
func (s *t3AttachStream) Close()              { s.cancel() }

func (s *t3AttachStream) Resize(cols, rows uint16) error {
	if !s.interactive {
		return errors.New("t3_code attach is observe-only; resize refused")
	}
	if !proto.ValidBridgeResizeSize(cols, rows) {
		return fmt.Errorf("invalid resize geometry %dx%d", cols, rows)
	}
	return nil
}

func (s *t3AttachStream) Write(data []byte) error {
	if !s.interactive {
		return errors.New("t3_code attach is observe-only; write refused")
	}
	var toSend []string
	var echo bytes.Buffer
	interrupt := false
	s.mu.Lock()
	for _, b := range data {
		switch b {
		case 0x03: // Ctrl+C
			s.lineBuf.Reset()
			echo.WriteString("^C\r\n")
			interrupt = true
		case '\r', '\n':
			msg := strings.TrimSpace(s.lineBuf.String())
			s.lineBuf.Reset()
			echo.WriteString("\r\n")
			if msg != "" {
				toSend = append(toSend, msg)
			}
		case 0x7f, '\b':
			cur := s.lineBuf.String()
			if len(cur) > 0 {
				runes := []rune(cur)
				s.lineBuf.Reset()
				s.lineBuf.WriteString(string(runes[:len(runes)-1]))
				echo.WriteString("\b \b")
			}
		default:
			if b >= 0x20 || b == '\t' {
				s.lineBuf.WriteByte(b)
				echo.WriteByte(b)
			}
		}
	}
	s.mu.Unlock()
	if echo.Len() > 0 && s.emit != nil {
		s.emit(herdrWireData, echo.Bytes())
	}
	if interrupt {
		go func() {
			stopCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			if err := s.b.t3WSClientFor(s.target.home, s.target.bin).StopThread(stopCtx, s.target.threadID); err != nil {
				if s.emit != nil {
					s.emit(herdrWireData, []byte("[T3 Code 中断失败: "+agentobs.TruncateUTF8(agentobs.RedactString(err.Error()), 160)+"]\r\n"))
				}
				return
			}
			if s.emit != nil {
				s.emit(herdrWireData, []byte("[→ T3 Code 已请求中断]\r\n"))
			}
		}()
	}
	for _, msg := range toSend {
		err := s.b.sendT3Message(context.Background(), s.target, msg)
		if err != nil {
			if s.emit != nil {
				s.emit(herdrWireData, []byte("\r\n[T3 Code 发送失败: "+agentobs.TruncateUTF8(agentobs.RedactString(err.Error()), 160)+"]\r\n"))
			}
			return err
		}
		if s.emit != nil {
			s.emit(herdrWireData, []byte("[→ T3 Code 已发送]\r\n"))
		}
	}
	return nil
}

func (b *ObserveBackend) attachT3Thread(ctx context.Context, local string, target t3ControlTarget, emit func(byte, []byte) bool, interactive bool) (agentobs.BridgeAttachStream, bool, *proto.BridgeRpcError) {
	sCtx, cancel := context.WithCancel(ctx)
	_, initialVT, _, _ := b.renderT3Thread(sCtx, target, target.title, "working")
	if emit != nil && initialVT != "" {
		emit(herdrWireData, []byte(initialVT))
	}
	interval := b.opts.T3PollInterval
	if interval <= 0 {
		interval = t3AttachPollInterval
	}
	stream := &t3AttachStream{
		b: b, local: local, target: target, interactive: interactive, emit: emit, cancel: cancel,
	}
	go func() {
		prev := initialVT
		tk := time.NewTicker(interval)
		defer tk.Stop()
		for {
			select {
			case <-sCtx.Done():
				return
			case <-tk.C:
				_, nextVT, _, ok := b.renderT3Thread(sCtx, target, target.title, "working")
				if !ok || nextVT == "" || nextVT == prev {
					continue
				}
				var payload []byte
				if prev != "" && strings.HasPrefix(nextVT, prev) {
					payload = []byte(nextVT[len(prev):])
				} else {
					payload = append([]byte("\x1b[2J\x1b[H"), []byte(nextVT)...)
				}
				prev = nextVT
				if emit != nil && !emit(herdrWireData, payload) {
					cancel()
					return
				}
			}
		}
	}()
	return stream, false, nil
}
