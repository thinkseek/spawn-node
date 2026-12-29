package agentexec

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/thinkseek/spawn-node/agentbackend"
	"github.com/thinkseek/spawn-node/agentobs"
	"github.com/thinkseek/spawn-node/proto"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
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
	ProjectID              string `json:"projectId,omitempty"`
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
	PendingRequestKind     string `json:"pendingRequestKind,omitempty"`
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
func t3ResolveAgent(provider, model string) string {
	if agent := t3ProviderToAgent(provider); agent != "t3_code" {
		return agent
	}
	m := strings.ToLower(strings.TrimSpace(model))
	if idx := strings.LastIndex(m, "/"); idx >= 0 {
		m = m[idx+1:]
	}
	switch {
	case strings.HasPrefix(m, "gemini"):
		return "agy"
	case strings.HasPrefix(m, "claude"), strings.HasPrefix(m, "deepseek"):
		return "claude"
	case strings.HasPrefix(m, "gpt"), strings.HasPrefix(m, "codex"), strings.HasPrefix(m, "o1"), strings.HasPrefix(m, "o3"), strings.HasPrefix(m, "o4"):
		return "codex"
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
func classifyT3PendingPhase(kind string) agentbackend.AgentPhase {
	lo := strings.ToLower(strings.TrimSpace(kind))
	switch {
	case strings.Contains(lo, "approval"), strings.Contains(lo, "permission"), strings.Contains(lo, "command"), strings.Contains(lo, "exec"), strings.Contains(lo, "file"):
		return agentbackend.PhaseWaitingApproval
	default:
		return agentbackend.PhaseWaitingInput
	}
}
func t3EntryToAgentPhase(th t3ThreadEntry) (agentbackend.AgentPhase, string, string) {
	if th.WaitingForInput {
		ph := classifyT3PendingPhase(th.PendingRequestKind)
		return ph, ph.CompatLegacyStatus(), "等待确认"
	}
	st := strings.ToLower(strings.TrimSpace(th.Status))
	if th.ActiveRunID != "" || isActiveT3RunStatus(th.ActivityRunStatus) {
		return agentbackend.PhaseWorking, "working", cmp.Or(t3Scrub(th.BackgroundTaskSummary, 96), "工作中")
	}
	if th.RunningSubagentCount > 0 {
		return agentbackend.PhaseWorking, "working", fmt.Sprintf("%d 个子代理运行中", th.RunningSubagentCount)
	}
	if th.AwaitedBackgroundTasks > 0 || th.BlockedOnThreadWait {
		if sum := t3Scrub(th.BackgroundTaskSummary, 84); sum != "" {
			return agentbackend.PhaseWorking, "working", "等待后台任务: " + sum
		}
		return agentbackend.PhaseWorking, "working", "等待后台任务"
	}
	if isActiveT3RunStatus(st) && st != "waiting" {
		return agentbackend.PhaseWorking, "working", cmp.Or(t3Scrub(th.BackgroundTaskSummary, 96), "工作中")
	}
	if st == "waiting" {
		return agentbackend.PhaseWorking, "working", "等待后台任务"
	}
	if st == "failed" {
		ph := agentbackend.PhaseError
		if isRateLimitText(th.LastError) {
			ph = agentbackend.PhaseRateLimited
		}
		return ph, ph.CompatLegacyStatus(), cmp.Or(t3Scrub(th.LastError, 96), "执行失败")
	}
	return agentbackend.PhaseIdle, "idle", cmp.Or(t3Scrub(th.LatestVisiblePreview, 96), "待命")
}
func t3EntryToAgentStatus(th t3ThreadEntry) (string, string) {
	_, st, act := t3EntryToAgentPhase(th)
	return st, act
}
func t3LocalAddress(agent, threadID string) string {
	key := "t3_code/" + agent + "/" + threadID
	return "proc-" + proto.SHA256Hex([]byte(key))[:20]
}
func t3LocalAddressQualified(agent, homeID, threadID string) string {
	key := "t3_code/" + homeID + "/" + agent + "/" + threadID
	return "proc-" + proto.SHA256Hex([]byte(key))[:20]
}
func t3CoveredKey(homeID, threadID string) string {
	return homeID + "\x00" + threadID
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
func (b *ObserveBackend) discoverT3Catalog(ctx context.Context, procs []HostProcess, t3PIDs map[uint32]bool) ([]proto.NodeTerminalSummary, map[string]bool, map[string]bool) {
	coveredHomes, coveredIDs := map[string]bool{}, map[string]bool{}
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
	addHome := func(home string, pid uint32, cwd, homeDir string) {
		if !filepath.IsAbs(home) {
			return
		}
		bin := b.opts.ResolveT3Binary(home)
		if bin == "" {
			return
		}
		hi := homes[home]
		if hi == nil {
			hi = &homeInfo{pid: pid, bin: bin}
			homes[home] = hi
		}
		addDir(hi, cwd)
		addDir(hi, homeDir)
	}
	if len(t3PIDs) > 0 && b.procRoot != "" {
		parents := make(map[uint32]uint32, len(procs))
		for _, p := range procs {
			parents[p.PID] = p.PPID
		}
		procHome := func(p HostProcess) (string, string) {
			env := processPaths(ctx, b.procRoot, filepath.Join(b.procRoot, strconv.Itoa(int(p.PID))), p.PID)
			home := env["T3CODE_HOME"]
			if home == "" && filepath.IsAbs(env["HOME"]) {
				home = filepath.Join(env["HOME"], ".t3")
			}
			return home, env["HOME"]
		}
		for _, p := range procs {
			if t3PIDs[p.PID] {
				home, hdir := procHome(p)
				addHome(home, p.PID, p.Cwd, hdir)
				continue
			}
			if p.PID == 0 {
				continue
			}
			fromT3 := false
			for i, pid := 0, p.PPID; i < 64 && pid > 1; i, pid = i+1, parents[pid] {
				if t3PIDs[pid] {
					fromT3 = true
					break
				}
			}
			if fromT3 {
				home, hdir := procHome(p)
				addHome(home, p.PPID, p.Cwd, hdir)
			}
		}
	}
	for _, home := range b.opts.DiscoverT3Homes() {
		if _, exists := homes[home]; exists || !filepath.IsAbs(home) {
			continue
		}
		if rt, ok := readT3ServerRuntime(home); ok {
			addHome(home, uint32(rt.PID), "", "")
		}
	}
	type homeCatalog struct {
		home, homeID string
		hi           *homeInfo
		threads      []t3ThreadEntry
	}
	keys := make([]string, 0, len(homes))
	for home := range homes {
		keys = append(keys, home)
	}
	sort.Strings(keys)
	threadHomes, homeIDs := map[string]map[string]bool{}, map[string]bool{}
	var catalogs []homeCatalog
	for _, home := range keys {
		hi, homeID := homes[home], t3HomeID(home)
		homeIDs[homeID] = true
		threads, err := b.t3WSClientFor(home, hi.bin).ListThreads(ctx)
		ok := err == nil
		if !ok {
			threads, ok = b.listT3ThreadsCached(ctx, hi.bin, home, hi.dirs)
		}
		if !ok {
			continue
		}
		coveredHomes[home] = true
		catalogs = append(catalogs, homeCatalog{home: home, homeID: homeID, hi: hi, threads: threads})
		for _, th := range threads {
			if th.ThreadID == "" || th.Archived {
				continue
			}
			if threadHomes[th.ThreadID] == nil {
				threadHomes[th.ThreadID] = map[string]bool{}
			}
			threadHomes[th.ThreadID][homeID] = true
		}
	}
	multiHome := len(homeIDs) > 1
	var out []proto.NodeTerminalSummary
	for _, hc := range catalogs {
		added := 0
		for _, th := range hc.threads {
			active := isT3EntryActive(th)
			if th.ThreadID == "" || th.Archived || (th.Settled && !active) {
				continue
			}
			ck := t3CoveredKey(hc.homeID, th.ThreadID)
			if coveredIDs[ck] {
				continue
			}
			coveredIDs[ck] = true
			single := len(threadHomes[th.ThreadID]) == 1
			if single {
				coveredIDs[th.ThreadID] = true
			}
			agent := t3ResolveAgent(th.ProviderInstanceID, th.Model)
			qualified := multiHome || !single
			local := t3LocalAddress(agent, th.ThreadID)
			if qualified {
				local = t3LocalAddressQualified(agent, hc.homeID, th.ThreadID)
			}
			agentPhase, agentStatus, activity := t3EntryToAgentPhase(th)
			title := strings.TrimSpace(th.Title)
			if title == "" {
				title = agent + " · " + proto.SHA256Hex([]byte(th.ThreadID))[:8]
			}
			fullTitle := "T3 Code · " + title
			labels := map[string]string{carrierLabelKey: "t3_code", sourceLabelKey: "t3_code", t3ThreadLabelKey: th.ThreadID}
			if qualified {
				labels[t3HomeLabelKey] = hc.homeID
			}
			if th.Model != "" {
				labels[t3ModelLabelKey] = t3FirstNonEmpty(th.ProviderInstanceID+"/"+th.Model, th.ProviderInstanceID, th.Model)
				if th.ProviderInstanceID == "" {
					labels[t3ModelLabelKey] = th.Model
				}
			}
			b.setT3Target(local, t3ControlTarget{bin: hc.hi.bin, home: hc.home, threadID: th.ThreadID, title: fullTitle, agent: agent})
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
				State: liveStateFromFields(true, int(hc.hi.pid), nil, nil, ""),
				Cwd:   th.WorktreePath, Title: fullTitle, Argv: []string{}, Labels: labels,
				Cols: 120, Rows: 40, Agent: &agentCopy, AgentStatus: agentStatus, AgentPhase: string(agentPhase),
				CurrentActivity: activityPtr(activity), ScreenPreview: preview,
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
	collect := func(args []string) bool {
		runCtx, cancel := context.WithTimeout(ctx, 4*time.Second)
		out, err := b.runT3(runCtx, bin, args, "")
		cancel()
		if err != nil {
			return false
		}
		var rows []t3ThreadEntry
		if json.Unmarshal(bytes.TrimSpace(out), &rows) != nil {
			return false
		}
		anyOK = true
		for _, r := range rows {
			if r.ThreadID != "" && !seen[r.ThreadID] {
				seen[r.ThreadID] = true
				combined = append(combined, r)
			}
		}
		return true
	}
	if !collect([]string{"thread", "list", "--base-dir", home, "--json"}) {
		for _, dir := range dirs {
			collect([]string{"thread", "list", "--base-dir", home, "--project", dir, "--json"})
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
	title, status := cmp.Or(strings.TrimSpace(resp.Thread.Title), fallbackTitle), cmp.Or(strings.TrimSpace(resp.Thread.Status), fallbackStatus)
	fmt.Fprintf(&sb, "═══ T3 Code · %s ═══\n", title)
	meta := []string{}
	if resp.Thread.Model != "" {
		model := resp.Thread.Model
		if resp.Thread.ProviderInstanceID != "" {
			model = resp.Thread.ProviderInstanceID + "/" + model
		}
		meta = append(meta, "模型: "+model)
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
		role := map[string]string{"user": "用户", "assistant": "助手", "system": "系统"}[m.Role]
		if role == "" {
			role = m.Role
		}
		if text := strings.TrimSpace(m.Text); text != "" {
			fmt.Fprintf(&sb, "\n[%s]\n%s\n", role, text)
		}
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
		if hint := strings.TrimSpace(resp.LiveActivity); hint != "" {
			sb.WriteString(" (" + hint + ")")
		}
		sb.WriteString("\n")
	}
	plain := agentobs.TailUTF8(agentobs.RedactString(sb.String()), proto.MaxSnapshotVTBytes)
	vt := agentobs.TailUTF8(strings.ReplaceAll(strings.ReplaceAll(plain, "\r\n", "\n"), "\n", "\r\n"), proto.MaxSnapshotVTBytes)
	th := resp.Thread
	th.Status = status
	statusOut, _ := t3EntryToAgentStatus(th)
	return plain, vt, statusOut
}
func populateT3LiveActivity(resp *t3ThreadShowResponse, target t3ControlTarget, fallbackStatus string) {
	status := cmp.Or(strings.TrimSpace(resp.Thread.Status), fallbackStatus)
	if (!isActiveT3RunStatus(status) && resp.Thread.RunningSubagentCount == 0 && resp.Thread.AwaitedBackgroundTasks == 0 && !resp.Thread.BlockedOnThreadWait) || strings.TrimSpace(resp.LiveActivity) != "" {
		return
	}
	for i := len(resp.WorkItems) - 1; i >= 0; i-- {
		wi := resp.WorkItems[i]
		if wi.Status == "running" {
			if act := strings.TrimSpace(cmp.Or(wi.Title, wi.Command, wi.ToolName, wi.FilePath, wi.Type)); act != "" {
				resp.LiveActivity = act
				return
			}
		}
	}
	resp.LiveActivity = cmp.Or(
		func() string {
			if resp.Thread.RunningSubagentCount > 0 {
				return fmt.Sprintf("%d 个子代理运行中", resp.Thread.RunningSubagentCount)
			}
			return ""
		}(), t3Scrub(resp.Thread.BackgroundTaskSummary, 96))
}
func (b *ObserveBackend) renderT3Thread(ctx context.Context, target t3ControlTarget, fallbackTitle, fallbackStatus string) (string, string, string, bool) {
	plain, vt, status, _, _, ok := b.renderT3ThreadSnapshot(ctx, target, fallbackTitle, fallbackStatus)
	return plain, vt, status, ok
}
func (b *ObserveBackend) renderT3ThreadSnapshot(ctx context.Context, target t3ControlTarget, fallbackTitle, fallbackStatus string) (string, string, string, *string, *t3ThreadShowResponse, bool) {
	client := b.t3WSClientFor(target.home, target.bin)
	if resp, ok := client.HotThreadProjection(target.threadID); ok {
		populateT3LiveActivity(&resp, target, fallbackStatus)
		plain, vt, status := b.formatT3ShowResponse(resp, target, fallbackTitle, fallbackStatus)
		return plain, vt, status, buildT3SnapshotJSON(resp), &resp, true
	}
	if resp, err := client.GetThreadProjection(ctx, target.threadID); err == nil && (resp.Thread.ThreadID != "" || len(resp.Messages) > 0 || len(resp.PendingRequests) > 0 || len(resp.WorkItems) > 0) {
		_ = client.EnsureThreadSubscription(ctx, target.threadID)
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
	plain := agentobs.TailUTF8(agentobs.RedactString(string(out)), proto.MaxSnapshotVTBytes)
	vt := agentobs.TailUTF8(strings.ReplaceAll(strings.ReplaceAll(plain, "\r\n", "\n"), "\n", "\r\n"), proto.MaxSnapshotVTBytes)
	return plain, vt, fallbackStatus, nil, nil, true
}
func (b *ObserveBackend) snapshotT3Thread(ctx context.Context, s proto.NodeTerminalSummary, target t3ControlTarget) *proto.RemoteRawSnapshot {
	plain, vt, status, t3JSON, resp, ok := b.renderT3ThreadSnapshot(ctx, target, s.Title, s.AgentStatus)
	var rawVT *string
	if t3JSON != nil {
		plain = agentobs.TailUTF8(plain, t3SnapshotRawTextWithJSONMaxBytes)
	} else {
		rawVT = &vt
	}
	snapPhase := s.AgentPhase
	if resp != nil {
		th := resp.Thread
		if th.PendingRequestKind == "" && len(resp.PendingRequests) > 0 {
			th.PendingRequestKind = resp.PendingRequests[0].Kind
		}
		if len(resp.PendingRequests) > 0 {
			th.WaitingForInput = true
		}
		ph, _, _ := t3EntryToAgentPhase(th)
		snapPhase = string(ph)
	}
	snap := &proto.RemoteRawSnapshot{
		Local: s.Local, Origin: s.Origin, State: s.State, Cols: s.Cols, Rows: s.Rows,
		Title: &s.Title, RawVT: rawVT, RawText: &plain, How: ptrStr("t3_code"),
		Complete: ok, Agent: s.Agent, AgentStatus: status, AgentPhase: snapPhase, T3JSON: t3JSON,
	}
	fitT3SnapshotFrame(snap, resp)
	return snap
}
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
		for _, cap := range []int{8 * 1024, 2 * 1024, 0} {
			if cap == 0 {
				snap.RawText = nil
			} else if snap.RawText != nil {
				v := agentobs.TailUTF8(*snap.RawText, cap)
				snap.RawText = &v
			}
			if frameSize() <= proto.MaxBridgeWSPayload {
				return
			}
		}
		if resp != nil {
			for _, cap := range []int{88 * 1024, 64 * 1024, 48 * 1024, 32 * 1024, 16 * 1024} {
				snap.T3JSON = buildT3SnapshotJSONWithLimit(*resp, cap)
				if frameSize() <= proto.MaxBridgeWSPayload {
					return
				}
			}
		}
		return
	}
	for _, cap := range []int{96 * 1024, 64 * 1024, 32 * 1024, 16 * 1024, 8 * 1024} {
		if snap.RawText != nil {
			v := agentobs.TailUTF8(*snap.RawText, cap)
			snap.RawText = &v
		}
		if snap.RawVT != nil {
			v := agentobs.TailUTF8(*snap.RawVT, cap)
			snap.RawVT = &v
		}
		if frameSize() <= proto.MaxBridgeWSPayload {
			return
		}
	}
	snap.RawVT = nil
	if snap.RawText != nil {
		v := agentobs.TailUTF8(*snap.RawText, 4*1024)
		snap.RawText = &v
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
	sendRes := func(turn uint64) *proto.BridgeRpcResult {
		return &proto.BridgeRpcResult{Method: "terminal.send", Terminal: local, Status: ptrStr("working"), Turn: &turn, Started: ptrBool(true)}
	}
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
			deadline := time.Now().Add(time.Duration(min(*cmd.WaitTimeoutMs, uint64(15000))) * time.Millisecond)
			tk := time.NewTicker(500 * time.Millisecond)
			defer tk.Stop()
			for time.Now().Before(deadline) {
				select {
				case <-ctx.Done():
					return sendRes(turn), nil
				case <-tk.C:
					if cur, _, _, ok := b.renderT3Thread(ctx, target, target.title, "working"); ok && cur != before {
						return sendRes(turn), nil
					}
				}
			}
		}
		return sendRes(turn), nil
	case "terminal.wait":
		ms := uint64(5000)
		if cmd.TimeoutMs != nil {
			ms = min(*cmd.TimeoutMs, uint64(120000))
		}
		waitRes := func(reason, status string, turn uint64) *proto.BridgeRpcResult {
			ended := true
			return &proto.BridgeRpcResult{Method: cmd.Method, Terminal: local, Ended: &ended, Reason: reason, Status: &status, Turn: &turn}
		}
		check := func() (*proto.BridgeRpcResult, bool) {
			cur, _, status, ok := b.renderT3Thread(ctx, target, target.title, "working")
			turn := b.tmuxTurn.Load()
			if !ok {
				return nil, false
			}
			if cmd.OutputContains != nil {
				if strings.Contains(cur, *cmd.OutputContains) {
					return waitRes("output", status, turn), true
				}
				return nil, false
			}
			if status != "working" {
				return waitRes("idle", status, turn), true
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
				return waitRes("timeout", "working", b.tmuxTurn.Load()), nil
			case <-tk.C:
				if res, done := check(); done {
					return res, nil
				}
			}
		}
		return waitRes("timeout", "working", b.tmuxTurn.Load()), nil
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
		if err := proto.ValidateRespondAnswers(cmd.Answers); err != nil {
			return nil, rpcErr(400, "invalid_params", err.Error())
		}
		outcome, err := b.t3WSClientFor(target.home, target.bin).RespondRuntimeRequest(ctx, target.threadID, reqID, cmd.Decision, cmd.Feedback, cmd.Answers)
		if err != nil {
			return nil, rpcErr(502, "t3_respond_failed", agentobs.TruncateUTF8(err.Error(), 240))
		}
		b.invalidateT3ListCache(target.home)
		return &proto.BridgeRpcResult{Method: "terminal.respond", RequestID: reqID, Outcome: outcome}, nil
	}
	return nil, rpcErr(409, "unsupported_method", "t3_code thread supports terminal.send, terminal.interrupt, terminal.respond, and terminal.wait")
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
	emitErr := func(prefix string, err error) {
		if s.emit != nil {
			s.emit(herdrWireData, []byte(prefix+agentobs.TruncateUTF8(agentobs.RedactString(err.Error()), 160)+"]\r\n"))
		}
	}
	var toSend []string
	var echo bytes.Buffer
	interrupt := false
	s.mu.Lock()
	for _, b := range data {
		switch {
		case b == 0x03:
			s.lineBuf.Reset()
			echo.WriteString("^C\r\n")
			interrupt = true
		case b == '\r' || b == '\n':
			if msg := strings.TrimSpace(s.lineBuf.String()); msg != "" {
				toSend = append(toSend, msg)
			}
			s.lineBuf.Reset()
			echo.WriteString("\r\n")
		case b == 0x7f || b == '\b':
			if cur := []rune(s.lineBuf.String()); len(cur) > 0 {
				s.lineBuf.Reset()
				s.lineBuf.WriteString(string(cur[:len(cur)-1]))
				echo.WriteString("\b \b")
			}
		case b >= 0x20 || b == '\t':
			s.lineBuf.WriteByte(b)
			echo.WriteByte(b)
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
				emitErr("[T3 Code 中断失败: ", err)
				return
			}
			if s.emit != nil {
				s.emit(herdrWireData, []byte("[→ T3 Code 已请求中断]\r\n"))
			}
		}()
	}
	for _, msg := range toSend {
		if err := s.b.sendT3Message(context.Background(), s.target, msg); err != nil {
			emitErr("\r\n[T3 Code 发送失败: ", err)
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
	stream := &t3AttachStream{b: b, local: local, target: target, interactive: interactive, emit: emit, cancel: cancel}
	client := b.t3WSClientFor(target.home, target.bin)
	go func() {
		prev := initialVT
		tk := time.NewTicker(interval)
		defer tk.Stop()
		notifyCh, _ := client.ThreadSubscriptionNotify(target.threadID)
		refreshNotify := func() {
			if ch, ok := client.ThreadSubscriptionNotify(target.threadID); ok {
				notifyCh = ch
			}
		}
		emitUpdate := func() bool {
			_, nextVT, _, ok := b.renderT3Thread(sCtx, target, target.title, "working")
			if !ok || nextVT == "" || nextVT == prev {
				return true
			}
			payload := []byte("\x1b[2J\x1b[H" + nextVT)
			if prev != "" && strings.HasPrefix(nextVT, prev) {
				payload = []byte(nextVT[len(prev):])
			}
			prev = nextVT
			if emit != nil && !emit(herdrWireData, payload) {
				cancel()
				return false
			}
			return true
		}
		for {
			select {
			case <-sCtx.Done():
				return
			case <-notifyCh:
				if !emitUpdate() {
					return
				}
				refreshNotify()
			case <-tk.C:
				if client.ThreadSubscriptionReady(target.threadID) {
					refreshNotify()
					continue
				}
				if !emitUpdate() {
					return
				}
				refreshNotify()
			}
		}
	}()
	return stream, false, nil
}
