package agentexec

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"
)

const (
	t3MaxProjectionMsgs   = 50
	t3MaxWorkItemsInitial = 64
	t3MaxPlansInitial     = 12
	t3MaxTurnDiffsInitial = 16
)

var t3ProjectionFields = []string{
	"runs",
	"providerSessions",
	"providerThreads",
	"runtimeRequests",
	"messages",
	"plans",
	"turnItems",
	"checkpoints",
	"subagents",
}

type t3BackgroundTaskWire struct {
	TaskID      string `json:"taskId"`
	Description string `json:"description"`
	Kind        string `json:"kind"`
	Awaited     bool   `json:"awaited"`
}

type t3VisibleMessageWire struct {
	Role string `json:"role"`
	Text string `json:"text"`
}

type t3ShellThreadWire struct {
	ID                     string                 `json:"id"`
	ProjectID              string                 `json:"projectId"`
	Title                  string                 `json:"title"`
	Status                 string                 `json:"status"`
	ProviderInstanceID     string                 `json:"providerInstanceId"`
	ModelSelection         *t3ModelSelWire        `json:"modelSelection"`
	RuntimeMode            string                 `json:"runtimeMode"`
	InteractionMode        string                 `json:"interactionMode"`
	Branch                 *string                `json:"branch"`
	WorktreePath           *string                `json:"worktreePath"`
	ActiveRunID            *string                `json:"activeRunId"`
	ActivityRunStartedAt   *string                `json:"activityRunStartedAt"`
	ActivityRunStatus      *string                `json:"activityRunStatus"`
	LatestRunStartedAt     *string                `json:"latestRunStartedAt"`
	RunningSubagentCount   int                    `json:"runningSubagentCount"`
	PendingBackgroundTasks []t3BackgroundTaskWire `json:"pendingBackgroundTasks"`
	BlockedOnThreadWait    bool                   `json:"blockedOnThreadWait"`
	LatestVisibleMessage   *t3VisibleMessageWire  `json:"latestVisibleMessage"`
	SettledAt              *string                `json:"settledAt"`
	ArchivedAt             *string                `json:"archivedAt"`
	DeletedAt              *string                `json:"deletedAt"`
	ItemCount              int                    `json:"itemCount"`
	UpdatedAt              string                 `json:"updatedAt"`
	LastError              *string                `json:"lastError"`
	PendingRuntimeRequest  json.RawMessage        `json:"pendingRuntimeRequest"`
}

type t3ModelSelWire struct {
	InstanceID string `json:"instanceId"`
	Model      string `json:"model"`
}

func derefStr(p *string) string {
	if p == nil {
		return ""
	}
	return *p
}

func summarizeBackgroundTasks(tasks []t3BackgroundTaskWire) (int, string) {
	awaited := 0
	summary := ""
	for _, tk := range tasks {
		if !tk.Awaited {
			continue
		}
		awaited++
		if summary == "" {
			if desc := strings.TrimSpace(tk.Description); desc != "" {
				summary = t3Scrub(desc, 120)
			} else if kind := strings.TrimSpace(tk.Kind); kind != "" {
				summary = t3Scrub(kind, 64)
			}
		}
	}
	return awaited, summary
}

func normalizeT3EntryStatus(e *t3ThreadEntry) {
	if e.WaitingForInput {
		e.Status = "waiting"
		return
	}
	st := strings.ToLower(strings.TrimSpace(e.Status))
	if e.ActiveRunID != "" || isActiveT3RunStatus(e.ActivityRunStatus) || isActiveT3RunStatus(st) ||
		e.RunningSubagentCount > 0 || e.AwaitedBackgroundTasks > 0 || e.BlockedOnThreadWait {
		e.Status = "running"
		return
	}
	if st == "failed" {
		e.Status = "failed"
		return
	}
	e.Status = "idle"
}

func extractT3PendingRequestKind(raw json.RawMessage) string {
	if jsonRawIsNull(raw) {
		return ""
	}
	var obj struct {
		Kind        string `json:"kind"`
		RequestKind string `json:"requestKind"`
		Type        string `json:"type"`
	}
	if json.Unmarshal(raw, &obj) != nil {
		return ""
	}
	return strings.TrimSpace(t3FirstNonEmpty(obj.Kind, obj.RequestKind, obj.Type))
}

func (w t3ShellThreadWire) toEntry() t3ThreadEntry {
	prov := w.ProviderInstanceID
	model := ""
	if w.ModelSelection != nil {
		if prov == "" {
			prov = w.ModelSelection.InstanceID
		}
		model = w.ModelSelection.Model
	}
	waiting := !jsonRawIsNull(w.PendingRuntimeRequest)
	pendingKind := extractT3PendingRequestKind(w.PendingRuntimeRequest)
	activeRunID := derefStr(w.ActiveRunID)
	activeStarted := derefStr(w.ActivityRunStartedAt)
	if activeStarted == "" && activeRunID != "" {
		activeStarted = derefStr(w.LatestRunStartedAt)
	}
	awaited, bgSummary := summarizeBackgroundTasks(w.PendingBackgroundTasks)
	preview := ""
	if w.LatestVisibleMessage != nil {
		preview = t3Scrub(w.LatestVisibleMessage.Text, 120)
	}
	ent := t3ThreadEntry{
		ThreadID:               w.ID,
		ProjectID:              w.ProjectID,
		Title:                  w.Title,
		Status:                 w.Status,
		ActivityRunStatus:      derefStr(w.ActivityRunStatus),
		RunningSubagentCount:   w.RunningSubagentCount,
		AwaitedBackgroundTasks: awaited,
		BackgroundTaskSummary:  bgSummary,
		BlockedOnThreadWait:    w.BlockedOnThreadWait,
		LatestVisiblePreview:   preview,
		ProviderInstanceID:     prov,
		Model:                  model,
		Branch:                 derefStr(w.Branch),
		WorktreePath:           derefStr(w.WorktreePath),
		RuntimeMode:            w.RuntimeMode,
		InteractionMode:        w.InteractionMode,
		ActiveRunID:            activeRunID,
		ActiveRunStartedAt:     activeStarted,
		LastError:              derefStr(w.LastError),
		WaitingForInput:        waiting,
		PendingRequestKind:     pendingKind,
		Settled:                w.SettledAt != nil && *w.SettledAt != "",
		Archived:               (w.ArchivedAt != nil && *w.ArchivedAt != "") || (w.DeletedAt != nil && *w.DeletedAt != ""),
		ItemCount:              w.ItemCount,
		UpdatedAt:              w.UpdatedAt,
	}
	normalizeT3EntryStatus(&ent)
	return ent
}

func normalizeWorkItemStatus(s string) string {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "pending", "idle", "waiting":
		return "pending"
	case "running":
		return "running"
	case "completed":
		return "completed"
	case "failed":
		return "failed"
	case "cancelled", "rolled_back":
		return "cancelled"
	case "interrupted":
		return "interrupted"
	default:
		return ""
	}
}

func normalizePlanStatus(s string) string {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "draft", "active", "completed", "superseded":
		return strings.ToLower(strings.TrimSpace(s))
	default:
		return ""
	}
}

func normalizePlanStepStatus(s string) string {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "pending", "running", "completed":
		return strings.ToLower(strings.TrimSpace(s))
	case "in_progress":
		return "running"
	default:
		return "pending"
	}
}

func isActiveT3RunStatus(status string) bool {
	switch strings.ToLower(strings.TrimSpace(status)) {
	case "preparing", "queued", "starting", "running", "working", "in_progress", "waiting":
		return true
	default:
		return false
	}
}

func parseT3TimeMs(raw string) (int64, bool) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return 0, false
	}
	if t, err := time.Parse(time.RFC3339Nano, s); err == nil {
		return t.UnixMilli(), true
	}
	if t, err := time.Parse(time.RFC3339, s); err == nil {
		return t.UnixMilli(), true
	}
	return 0, false
}

func t3RunOrdinal(runID string) (int, bool) {
	idx := strings.LastIndex(runID, ":ordinal:")
	if idx < 0 {
		return 0, false
	}
	n, err := strconv.Atoi(strings.TrimSpace(runID[idx+len(":ordinal:"):]))
	return n, err == nil
}

func t3RoleRank(role string) int {
	switch role {
	case "user":
		return 0
	case "system":
		return 1
	default:
		return 2
	}
}

func t3RunLess(a, b string, runOrder map[string]int) (less, decided bool) {
	if a == "" || b == "" || a == b {
		return false, false
	}
	oa, oka := runOrder[a]
	ob, okb := runOrder[b]
	if oka && okb && oa != ob {
		return oa < ob, true
	}
	na, oka := t3RunOrdinal(a)
	nb, okb := t3RunOrdinal(b)
	if oka && okb && na != nb {
		return na < nb, true
	}
	return false, false
}

func t3NotificationMatchesSyntheticID(id string, syntheticMsgIDs map[string]bool) bool {
	if id == "" {
		return false
	}
	if syntheticMsgIDs[id] {
		return true
	}
	rem, ok := strings.CutPrefix(id, "turn-item:message:")
	if !ok {
		return false
	}
	if syntheticMsgIDs[rem] {
		return true
	}
	if dec, err := url.PathUnescape(rem); err == nil && syntheticMsgIDs[dec] {
		return true
	}
	return false
}

func extractBalancedDelegatedTitle(line string) string {
	idx := strings.Index(strings.ToLower(line), "delegated-task:")
	if idx < 0 {
		return ""
	}
	s := line[idx:]
	endTok := strings.IndexAny(s, " \t")
	if endTok < 0 {
		return ""
	}
	rest := strings.TrimLeft(s[endTok:], " \t")
	if !strings.HasPrefix(rest, "(") {
		return ""
	}
	depth := 0
	for i := 0; i < len(rest); i++ {
		switch rest[i] {
		case '(':
			depth++
		case ')':
			depth--
			if depth == 0 {
				return strings.TrimSpace(rest[1:i])
			}
		}
	}
	trimmed := rest[1:]
	if cut := strings.Index(trimmed, " in child thread"); cut >= 0 {
		trimmed = trimmed[:cut]
	}
	return strings.TrimSpace(trimmed)
}

func classifySyntheticT3Message(m *t3ThreadMessage) bool {
	if m.Role != "user" {
		return false
	}
	switch {
	case !jsonRawIsNull(m.DelegatedCompletion):
		m.Role = "system"
		m.Kind = "delegated_completion"
		return true
	case !jsonRawIsNull(m.Notification):
		m.Role = "system"
		m.Kind = "notification"
		return true
	case m.ScheduledTaskID != nil && strings.TrimSpace(*m.ScheduledTaskID) != "":
		m.Role = "system"
		m.Kind = "scheduled"
		return true
	case m.CreatedBy != "" && m.CreatedBy != "user":
		m.Role = "system"
		m.Kind = "system_trigger"
		return true
	default:
		return false
	}
}

func parseT3Failure(raw json.RawMessage) (class, msg string) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return "", ""
	}
	if trimmed[0] == '"' {
		var s string
		if json.Unmarshal(trimmed, &s) == nil {
			return "", s
		}
		return "", ""
	}
	var obj struct {
		Class   string `json:"class"`
		Message string `json:"message"`
	}
	if json.Unmarshal(trimmed, &obj) == nil {
		return obj.Class, obj.Message
	}
	return "", ""
}

func (c *t3WSClient) cachedThread(threadID string) (t3ThreadEntry, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	ent, ok := c.threads[threadID]
	if ok {
		c.resolveThreadCwdLocked(&ent)
	}
	return ent, ok
}

func (c *t3WSClient) knownActiveRunID(threadID string) string {
	c.mu.Lock()
	defer c.mu.Unlock()
	if id := c.activeRuns[threadID]; id != "" {
		return id
	}
	if ent, ok := c.threads[threadID]; ok && ent.ActiveRunID != "" {
		return ent.ActiveRunID
	}
	return ""
}

type t3CheckpointFileWire struct {
	Path      string `json:"path"`
	Additions int    `json:"additions"`
	Deletions int    `json:"deletions"`
}

type t3CheckpointTotalWire struct {
	Count     int `json:"count"`
	Additions int `json:"additions"`
	Deletions int `json:"deletions"`
}

func buildTurnDiffFromCheckpoint(runID string, files []t3CheckpointFileWire, total *t3CheckpointTotalWire) (t3TurnDiff, bool) {
	td := t3TurnDiff{RunID: runID}
	if len(files) > 0 {
		limit := min(len(files), 32)
		td.Files = make([]t3TurnDiffFile, 0, limit)
		for _, f := range files {
			p := t3Scrub(f.Path, 512)
			if p == "" {
				continue
			}
			td.Additions += f.Additions
			td.Deletions += f.Deletions
			if len(td.Files) < 32 {
				td.Files = append(td.Files, t3TurnDiffFile{
					Path:      p,
					Additions: f.Additions,
					Deletions: f.Deletions,
				})
			}
		}
		td.FilesCount = len(files)
	}
	if total != nil {
		if total.Count > 0 || td.FilesCount == 0 {
			td.FilesCount = total.Count
		}
		if total.Additions > 0 || td.Additions == 0 {
			td.Additions = total.Additions
		}
		if total.Deletions > 0 || td.Deletions == 0 {
			td.Deletions = total.Deletions
		}
	}
	if td.FilesCount == 0 && td.Additions == 0 && td.Deletions == 0 && len(td.Files) == 0 {
		return t3TurnDiff{}, false
	}
	return td, true
}

func (c *t3WSClient) GetThreadProjection(ctx context.Context, threadID string) (t3ThreadShowResponse, error) {
	raw, err := c.call(ctx, "orchestration.getThreadProjection", map[string]any{
		"threadId":                      threadID,
		"fields":                        t3ProjectionFields,
		"acceptPrunedOffWindowMessages": true,
		"omitCheckpointFiles":           true,
	})
	if err != nil {
		return t3ThreadShowResponse{}, err
	}
	var proj struct {
		Thread t3ShellThreadWire `json:"thread"`
		Runs   []struct {
			ID            string `json:"id"`
			Status        string `json:"status"`
			RequestedAt   string `json:"requestedAt"`
			StartedAt     string `json:"startedAt"`
			WorkStartedAt string `json:"workStartedAt"`
			CompletedAt   string `json:"completedAt"`
		} `json:"runs"`
		ProviderSessions []struct {
			ID        string  `json:"id"`
			Status    string  `json:"status"`
			LastError *string `json:"lastError"`
		} `json:"providerSessions"`
		Messages        []t3ThreadMessage `json:"messages"`
		RuntimeRequests []struct {
			ID     string `json:"id"`
			Kind   string `json:"kind"`
			Status string `json:"status"`
			Prompt string `json:"prompt"`
		} `json:"runtimeRequests"`
		Plans []struct {
			ID          string `json:"id"`
			RunID       string `json:"runId"`
			Kind        string `json:"kind"`
			Status      string `json:"status"`
			Title       string `json:"title"`
			Markdown    string `json:"markdown"`
			Explanation string `json:"explanation"`
			Steps       []struct {
				ID     string `json:"id"`
				Text   string `json:"text"`
				Status string `json:"status"`
			} `json:"steps"`
		} `json:"plans"`
		Checkpoints []struct {
			ID         string                 `json:"id"`
			RunID      string                 `json:"runId"`
			Status     string                 `json:"status"`
			Files      []t3CheckpointFileWire `json:"files"`
			FilesTotal *t3CheckpointTotalWire `json:"filesTotal"`
		} `json:"checkpoints"`
		Subagents []struct {
			ID     string `json:"id"`
			Status string `json:"status"`
			Title  string `json:"title"`
		} `json:"subagents"`
		TurnItems []struct {
			ID          string          `json:"id"`
			RunID       string          `json:"runId"`
			Type        string          `json:"type"`
			Status      string          `json:"status"`
			Title       string          `json:"title"`
			StartedAt   string          `json:"startedAt"`
			CompletedAt string          `json:"completedAt"`
			Text        string          `json:"text"`
			Message     string          `json:"message"`
			Summary     string          `json:"summary"`
			Detail      string          `json:"detail"`
			Input       json.RawMessage `json:"input"`
			Output      json.RawMessage `json:"output"`
			ExitCode    *int            `json:"exitCode"`
			FileName    string          `json:"fileName"`
			Additions   int             `json:"additions"`
			Deletions   int             `json:"deletions"`
			DiffStr     string          `json:"diffStr"`
			Changes     []struct {
				Operation string `json:"operation"`
				Path      string `json:"path"`
			} `json:"changes"`
			Pattern            string            `json:"pattern"`
			Patterns           []string          `json:"patterns"`
			Results            []json.RawMessage `json:"results"`
			ToolName           string            `json:"toolName"`
			ViewedImagePath    string            `json:"viewedImagePath"`
			ProviderInstanceID string            `json:"providerInstanceId"`
			Progress           string            `json:"progress"`
			Result             string            `json:"result"`
			Failure            json.RawMessage   `json:"failure"`
			BeforeTokenCount   *int              `json:"beforeTokenCount"`
			AfterTokenCount    *int              `json:"afterTokenCount"`
			PlanID             string            `json:"planId"`
			Markdown           string            `json:"markdown"`
			Explanation        string            `json:"explanation"`
			Steps              []struct {
				ID     string `json:"id"`
				Text   string `json:"text"`
				Status string `json:"status"`
			} `json:"steps"`
			CheckpointID string                 `json:"checkpointId"`
			Files        []t3CheckpointFileWire `json:"files"`
			FilesTotal   *t3CheckpointTotalWire `json:"filesTotal"`
			RequestID    string                 `json:"requestId"`
			RequestKind  string                 `json:"requestKind"`
			Prompt       string                 `json:"prompt"`
			Reason       string                 `json:"reason"`
			Options      []struct {
				Decision string `json:"decision"`
				Label    string `json:"label"`
				Warning  string `json:"warning"`
			} `json:"options"`
			Questions []struct {
				ID                string `json:"id"`
				Header            string `json:"header"`
				Question          string `json:"question"`
				MultiSelect       bool   `json:"multiSelect"`
				AllowCustomAnswer bool   `json:"allowCustomAnswer"`
				Options           []struct {
					Label       string `json:"label"`
					Description string `json:"description"`
					Value       string `json:"value"`
				} `json:"options"`
			} `json:"questions"`
		} `json:"turnItems"`
	}
	if err := json.Unmarshal(raw, &proj); err != nil {
		return t3ThreadShowResponse{}, err
	}

	runOrder := make(map[string]int, len(proj.Runs))
	for i, r := range proj.Runs {
		if r.ID != "" {
			runOrder[r.ID] = i
		}
	}

	// Build concise summaries for notification turnItems so synthetic system
	// messages inherit them cleanly without rendering duplicate work rows.
	notifSummaryByID := map[string]string{}
	for _, ti := range proj.TurnItems {
		if ti.Type == "notification" && ti.ID != "" && strings.TrimSpace(ti.Summary) != "" {
			notifSummaryByID[ti.ID] = t3Scrub(ti.Summary, 200)
		}
	}

	syntheticMsgIDs := map[string]bool{}
	msgs := make([]t3ThreadMessage, len(proj.Messages))
	copy(msgs, proj.Messages)
	for i := range msgs {
		if classifySyntheticT3Message(&msgs[i]) {
			if msgs[i].ID != "" {
				syntheticMsgIDs[msgs[i].ID] = true
				if msgs[i].Title == "" {
					msgs[i].Title = notifSummaryByID[msgs[i].ID]
				}
			}
			if msgs[i].Title == "" {
				for _, ln := range strings.Split(strings.TrimSpace(msgs[i].Text), "\n") {
					if t := strings.TrimSpace(ln); t != "" {
						if msgs[i].Kind == "delegated_completion" || strings.Contains(strings.ToLower(t), "delegated-task:") {
							if title := extractBalancedDelegatedTitle(t); title != "" {
								msgs[i].Title = t3Scrub(title, 200)
								break
							}
						}
						msgs[i].Title = t3Scrub(t, 140)
						break
					}
				}
			}
		}
	}

	sort.SliceStable(msgs, func(i, j int) bool {
		ti, oki := parseT3TimeMs(msgs[i].CreatedAt)
		tj, okj := parseT3TimeMs(msgs[j].CreatedAt)
		if oki && okj && ti != tj {
			return ti < tj
		}
		if less, decided := t3RunLess(msgs[i].RunID, msgs[j].RunID, runOrder); decided {
			return less
		}
		if oki && okj && ti == tj {
			return t3RoleRank(msgs[i].Role) < t3RoleRank(msgs[j].Role)
		}
		return false
	})

	omittedMsgs := 0
	if len(msgs) > t3MaxProjectionMsgs {
		omittedMsgs = len(msgs) - t3MaxProjectionMsgs
		msgs = msgs[len(msgs)-t3MaxProjectionMsgs:]
	}

	type turnReqDetail struct {
		kind      string
		prompt    string
		reason    string
		options   []t3ApprovalOption
		questions []t3UserInputQuestion
	}
	type planTurnDetail struct {
		title    string
		markdown string
		steps    []t3PlanStep
		runID    string
		kind     string
	}
	details := map[string]turnReqDetail{}
	planDetails := map[string]planTurnDetail{}
	var workItems []t3WorkItem
	var fallbackDiffs []t3TurnDiff
	errorByRun := map[string]string{}
	lastItemError := ""

	for _, ti := range proj.TurnItems {
		switch ti.Type {
		case "approval_request":
			if ti.RequestID == "" {
				continue
			}
			opts := make([]t3ApprovalOption, 0, len(ti.Options))
			for _, o := range ti.Options {
				if o.Decision != "" && len(opts) < 16 {
					opts = append(opts, t3ApprovalOption{
						Decision: o.Decision,
						Label:    t3Scrub(o.Label, 256),
						Warning:  t3Scrub(o.Warning, 512),
					})
				}
			}
			details[ti.RequestID] = turnReqDetail{kind: ti.RequestKind, prompt: ti.Prompt, reason: ti.Reason, options: opts}
		case "user_input_request":
			if ti.RequestID == "" {
				continue
			}
			qs := make([]t3UserInputQuestion, 0, len(ti.Questions))
			for _, q := range ti.Questions {
				if q.ID == "" || len(qs) >= 16 {
					continue
				}
				qopts := make([]t3UserInputOption, 0, len(q.Options))
				for _, o := range q.Options {
					if len(qopts) < 16 {
						qopts = append(qopts, t3UserInputOption{
							Label:       t3Scrub(o.Label, 256),
							Description: t3Scrub(o.Description, 512),
							Value:       t3Scrub(o.Value, 256),
						})
					}
				}
				qs = append(qs, t3UserInputQuestion{
					ID:                q.ID,
					Header:            t3Scrub(q.Header, 128),
					Question:          t3Scrub(q.Question, 1024),
					Options:           qopts,
					MultiSelect:       q.MultiSelect,
					AllowCustomAnswer: q.AllowCustomAnswer,
				})
			}
			details[ti.RequestID] = turnReqDetail{kind: "user_input", prompt: ti.Prompt, reason: ti.Reason, questions: qs}
		case "proposed_plan", "todo_list":
			pid := ti.PlanID
			if pid == "" {
				pid = ti.ID
			}
			if pid != "" {
				steps := make([]t3PlanStep, 0, min(len(ti.Steps), 64))
				for _, st := range ti.Steps {
					if len(steps) >= 64 {
						break
					}
					txt := t3Scrub(st.Text, 512)
					if txt == "" {
						continue
					}
					steps = append(steps, t3PlanStep{
						ID:     st.ID,
						Text:   txt,
						Status: normalizePlanStepStatus(st.Status),
					})
				}
				title := ti.Title
				if title == "" {
					title = ti.Explanation
				}
				planDetails[pid] = planTurnDetail{
					title:    title,
					markdown: ti.Markdown,
					steps:    steps,
					runID:    ti.RunID,
					kind:     ti.Type,
				}
			}
		case "checkpoint":
			if td, ok := buildTurnDiffFromCheckpoint(ti.RunID, ti.Files, ti.FilesTotal); ok {
				fallbackDiffs = append(fallbackDiffs, td)
			}
		case "reasoning", "command_execution", "file_change", "file_search", "web_search", "dynamic_tool", "subagent", "error", "system_notice", "notification", "compaction":
			wi := t3WorkItem{
				ID:          ti.ID,
				RunID:       ti.RunID,
				Type:        ti.Type,
				Status:      normalizeWorkItemStatus(ti.Status),
				Title:       t3Scrub(ti.Title, 256),
				StartedAt:   ti.StartedAt,
				CompletedAt: ti.CompletedAt,
			}
			switch ti.Type {
			case "reasoning":
				wi.Detail = t3ScrubMarkdown(ti.Text, 4096)
			case "command_execution":
				wi.Command = t3Scrub(t3RawJSONToString(ti.Input), 1024)
				wi.ExitCode = ti.ExitCode
				wi.Detail = t3ScrubMarkdown(t3RawJSONToString(ti.Output), 4096)
			case "file_change":
				fp := ti.FileName
				if fp == "" && len(ti.Changes) > 0 {
					fp = ti.Changes[0].Path
				}
				wi.FilePath = t3Scrub(fp, 512)
				wi.Additions = ti.Additions
				wi.Deletions = ti.Deletions
				wi.Detail = t3ScrubMarkdown(ti.DiffStr, 4096)
			case "file_search":
				if wi.Title == "" && ti.Pattern != "" {
					wi.Title = t3Scrub(ti.Pattern, 256)
				}
				var lines []string
				if ti.Pattern != "" {
					lines = append(lines, "pattern: "+ti.Pattern)
				}
				for i, r := range ti.Results {
					if i >= 10 {
						break
					}
					var fr struct {
						FileName string `json:"fileName"`
						Line     int    `json:"line"`
					}
					if json.Unmarshal(r, &fr) == nil && fr.FileName != "" {
						if fr.Line > 0 {
							lines = append(lines, fmt.Sprintf("%s:%d", fr.FileName, fr.Line))
						} else {
							lines = append(lines, fr.FileName)
						}
					}
				}
				wi.Detail = t3ScrubMarkdown(strings.Join(lines, "\n"), 2048)
			case "web_search":
				if wi.Title == "" && len(ti.Patterns) > 0 {
					wi.Title = t3Scrub(strings.Join(ti.Patterns, ", "), 256)
				}
				var lines []string
				for i, r := range ti.Results {
					if i >= 8 {
						break
					}
					var wr struct {
						Title string `json:"title"`
						URL   string `json:"url"`
					}
					if json.Unmarshal(r, &wr) == nil && (wr.Title != "" || wr.URL != "") {
						if wr.Title != "" && wr.URL != "" {
							lines = append(lines, wr.Title+" ("+wr.URL+")")
						} else if wr.Title != "" {
							lines = append(lines, wr.Title)
						} else {
							lines = append(lines, wr.URL)
						}
					}
				}
				wi.Detail = t3ScrubMarkdown(strings.Join(lines, "\n"), 2048)
			case "dynamic_tool":
				wi.ToolName = t3Scrub(ti.ToolName, 256)
				wi.FilePath = t3Scrub(ti.ViewedImagePath, 512)
				detail := t3RawJSONToString(ti.Output)
				if detail == "" {
					detail = t3RawJSONToString(ti.Input)
				}
				wi.Detail = t3ScrubMarkdown(detail, 4096)
			case "subagent":
				wi.ToolName = t3Scrub(ti.ProviderInstanceID, 128)
				detail := strings.TrimSpace(ti.Result)
				if detail == "" {
					detail = strings.TrimSpace(ti.Progress)
				}
				if detail == "" {
					detail = strings.TrimSpace(ti.Prompt)
				}
				wi.Detail = t3ScrubMarkdown(detail, 4096)
			case "error":
				cls, fmsg := parseT3Failure(ti.Failure)
				if wi.Title == "" {
					wi.Title = t3Scrub(cls, 256)
				}
				if fmsg == "" {
					fmsg = ti.Message
				}
				wi.Detail = t3ScrubMarkdown(fmsg, 2048)
				if fmsg != "" {
					lastItemError = fmsg
					if ti.RunID != "" {
						errorByRun[ti.RunID] = fmsg
					}
				}
			case "system_notice":
				wi.Detail = t3ScrubMarkdown(ti.Message, 2048)
			case "notification":
				if t3NotificationMatchesSyntheticID(ti.ID, syntheticMsgIDs) {
					continue
				}
				if wi.Title == "" {
					wi.Title = t3Scrub(ti.Summary, 256)
				}
				detail := strings.TrimSpace(ti.Detail)
				if detail == "" && ti.Summary != "" && wi.Title != t3Scrub(ti.Summary, 256) {
					detail = ti.Summary
				}
				wi.Detail = t3ScrubMarkdown(detail, 2048)
			case "compaction":
				detail := strings.TrimSpace(ti.Summary)
				if detail == "" && ti.BeforeTokenCount != nil && ti.AfterTokenCount != nil {
					detail = fmt.Sprintf("tokens: %d -> %d", *ti.BeforeTokenCount, *ti.AfterTokenCount)
				}
				wi.Detail = t3ScrubMarkdown(detail, 2048)
			}
			workItems = append(workItems, wi)
		}
	}
	sort.SliceStable(workItems, func(i, j int) bool {
		if less, decided := t3RunLess(workItems[i].RunID, workItems[j].RunID, runOrder); decided {
			return less
		}
		si := workItems[i].StartedAt
		if si == "" {
			si = workItems[i].CompletedAt
		}
		sj := workItems[j].StartedAt
		if sj == "" {
			sj = workItems[j].CompletedAt
		}
		ti, oki := parseT3TimeMs(si)
		tj, okj := parseT3TimeMs(sj)
		if oki && okj && ti != tj {
			return ti < tj
		}
		return false
	})
	if len(workItems) > t3MaxWorkItemsInitial {
		workItems = workItems[len(workItems)-t3MaxWorkItemsInitial:]
	}

	plans := make([]t3Plan, 0, len(proj.Plans))
	for _, pl := range proj.Plans {
		kind := pl.Kind
		if kind != "proposed_plan" && kind != "todo_list" {
			continue
		}
		pd := planDetails[pl.ID]
		title := pl.Title
		if title == "" {
			title = pd.title
		}
		if title == "" {
			title = pl.Explanation
		}
		md := pl.Markdown
		if md == "" {
			md = pd.markdown
		}
		steps := make([]t3PlanStep, 0, min(len(pl.Steps), 64))
		for _, st := range pl.Steps {
			if len(steps) >= 64 {
				break
			}
			txt := t3Scrub(st.Text, 512)
			if txt == "" {
				continue
			}
			steps = append(steps, t3PlanStep{
				ID:     st.ID,
				Text:   txt,
				Status: normalizePlanStepStatus(st.Status),
			})
		}
		if len(steps) == 0 && len(pd.steps) > 0 {
			steps = pd.steps
		}
		plans = append(plans, t3Plan{
			ID:       pl.ID,
			RunID:    pl.RunID,
			Kind:     kind,
			Status:   normalizePlanStatus(pl.Status),
			Title:    t3Scrub(title, 256),
			Markdown: t3ScrubMarkdown(md, 8192),
			Steps:    steps,
		})
	}
	sort.SliceStable(plans, func(i, j int) bool {
		less, decided := t3RunLess(plans[i].RunID, plans[j].RunID, runOrder)
		return decided && less
	})
	if len(plans) > t3MaxPlansInitial {
		plans = plans[len(plans)-t3MaxPlansInitial:]
	}

	var turnDiffs []t3TurnDiff
	diffIdxByRun := map[string]int{}
	addTurnDiff := func(td t3TurnDiff) {
		if td.RunID != "" {
			if idx, ok := diffIdxByRun[td.RunID]; ok {
				turnDiffs[idx] = td
				return
			}
			diffIdxByRun[td.RunID] = len(turnDiffs)
		}
		turnDiffs = append(turnDiffs, td)
	}
	for _, cp := range proj.Checkpoints {
		if cp.Status == "missing" {
			continue
		}
		if td, ok := buildTurnDiffFromCheckpoint(cp.RunID, cp.Files, cp.FilesTotal); ok {
			addTurnDiff(td)
		}
	}
	if len(turnDiffs) == 0 {
		for _, td := range fallbackDiffs {
			addTurnDiff(td)
		}
	}
	sort.SliceStable(turnDiffs, func(i, j int) bool {
		less, decided := t3RunLess(turnDiffs[i].RunID, turnDiffs[j].RunID, runOrder)
		return decided && less
	})
	if len(turnDiffs) > t3MaxTurnDiffsInitial {
		turnDiffs = turnDiffs[len(turnDiffs)-t3MaxTurnDiffsInitial:]
	}

	entry := proj.Thread.toEntry()
	if cached, ok := c.cachedThread(threadID); ok {
		fill := func(dst *string, src string) {
			if *dst == "" {
				*dst = src
			}
		}
		fill(&entry.Title, cached.Title)
		fill(&entry.ProjectID, cached.ProjectID)
		fill(&entry.ProviderInstanceID, cached.ProviderInstanceID)
		fill(&entry.Model, cached.Model)
		fill(&entry.Branch, cached.Branch)
		fill(&entry.WorktreePath, cached.WorktreePath)
		fill(&entry.RuntimeMode, cached.RuntimeMode)
		fill(&entry.InteractionMode, cached.InteractionMode)
		fill(&entry.UpdatedAt, cached.UpdatedAt)
		fill(&entry.ActiveRunID, cached.ActiveRunID)
		fill(&entry.ActiveRunStartedAt, cached.ActiveRunStartedAt)
		fill(&entry.ActivityRunStatus, cached.ActivityRunStatus)
		fill(&entry.BackgroundTaskSummary, cached.BackgroundTaskSummary)
		fill(&entry.LatestVisiblePreview, cached.LatestVisiblePreview)
		fill(&entry.LastError, cached.LastError)
		fill(&entry.Status, cached.Status)
		if entry.RunningSubagentCount == 0 {
			entry.RunningSubagentCount = cached.RunningSubagentCount
		}
		if entry.AwaitedBackgroundTasks == 0 {
			entry.AwaitedBackgroundTasks = cached.AwaitedBackgroundTasks
		}
		if !entry.BlockedOnThreadWait {
			entry.BlockedOnThreadWait = cached.BlockedOnThreadWait
		}
		if entry.ItemCount == 0 {
			entry.ItemCount = cached.ItemCount
		}
	}
	if len(proj.Subagents) > 0 {
		runningSubagents := 0
		for _, sa := range proj.Subagents {
			if isActiveT3RunStatus(sa.Status) {
				runningSubagents++
			}
		}
		entry.RunningSubagentCount = runningSubagents
	}

	var pending []t3PendingRequest
	for _, rr := range proj.RuntimeRequests {
		if (rr.Status != "pending" && rr.Status != "") || len(pending) >= 16 {
			continue
		}
		entry.WaitingForInput = true
		d := details[rr.ID]
		kind := rr.Kind
		if kind == "" {
			kind = d.kind
		}
		prompt := strings.TrimSpace(d.prompt)
		if prompt == "" {
			prompt = strings.TrimSpace(rr.Prompt)
		}
		pending = append(pending, t3PendingRequest{
			ID:        rr.ID,
			Kind:      kind,
			Prompt:    t3Scrub(prompt, 2048),
			Reason:    t3Scrub(d.reason, 1024),
			Options:   d.options,
			Questions: d.questions,
		})
	}

	// Derive V2 status, active_run_started_at, and error from runs, providerSessions,
	// runtimeRequests, subagents, awaited background tasks, and turnItems.
	var activeRunID, activeRunStartedAt string
	var latestRunID, latestRunStatus string
	for _, r := range proj.Runs {
		latestRunID = r.ID
		latestRunStatus = r.Status
		if isActiveT3RunStatus(r.Status) {
			activeRunID = r.ID
			started := r.StartedAt
			if started == "" {
				started = r.RequestedAt
			}
			if started == "" {
				started = r.WorkStartedAt
			}
			activeRunStartedAt = started
		}
	}
	if len(proj.Runs) > 0 {
		if activeRunID != "" {
			entry.ActiveRunID = activeRunID
			if activeRunStartedAt != "" {
				entry.ActiveRunStartedAt = activeRunStartedAt
			}
			if entry.WaitingForInput {
				entry.Status = "waiting"
			} else {
				entry.Status = "running"
			}
		} else {
			entry.ActiveRunID = ""
			entry.ActiveRunStartedAt = ""
			switch {
			case entry.WaitingForInput:
				entry.Status = "waiting"
			case entry.RunningSubagentCount > 0 || entry.AwaitedBackgroundTasks > 0 || entry.BlockedOnThreadWait:
				entry.Status = "running"
			case latestRunStatus == "failed":
				entry.Status = "failed"
			default:
				entry.Status = "idle"
			}
		}
		c.mu.Lock()
		if entry.ActiveRunID != "" {
			c.activeRuns[threadID] = entry.ActiveRunID
		} else {
			delete(c.activeRuns, threadID)
		}
		c.mu.Unlock()
	} else {
		// No runs in projection: consult providerSessions before falling back to thread/cache.
		psStatus := ""
		for _, ps := range proj.ProviderSessions {
			switch strings.ToLower(strings.TrimSpace(ps.Status)) {
			case "running", "working", "starting":
				psStatus = "running"
			case "waiting":
				if psStatus == "" {
					psStatus = "waiting"
				}
			case "error", "failed":
				if psStatus == "" {
					psStatus = "failed"
				}
			}
		}
		if psStatus != "" {
			entry.Status = psStatus
		}
		normalizeT3EntryStatus(&entry)
	}

	if entry.ItemCount == 0 {
		if len(proj.TurnItems) > 0 {
			entry.ItemCount = len(proj.TurnItems)
		} else {
			entry.ItemCount = len(proj.Messages)
		}
	}

	// Derive error cleanly (avoid stale errors when a newer run succeeded).
	errMsg := ""
	if proj.Thread.LastError != nil && strings.TrimSpace(*proj.Thread.LastError) != "" {
		errMsg = strings.TrimSpace(*proj.Thread.LastError)
	}
	if errMsg == "" && latestRunStatus == "failed" {
		if m := strings.TrimSpace(errorByRun[latestRunID]); m != "" {
			errMsg = m
		} else if strings.TrimSpace(lastItemError) != "" {
			errMsg = strings.TrimSpace(lastItemError)
		}
	}
	if errMsg == "" && (entry.Status == "failed" || len(proj.Runs) == 0) {
		for i := len(proj.ProviderSessions) - 1; i >= 0; i-- {
			ps := proj.ProviderSessions[i]
			if ps.LastError != nil && strings.TrimSpace(*ps.LastError) != "" {
				if ps.Status == "error" || entry.Status == "failed" {
					errMsg = strings.TrimSpace(*ps.LastError)
					break
				}
			}
		}
	}
	if errMsg == "" && entry.Status == "failed" && entry.LastError != "" {
		errMsg = strings.TrimSpace(entry.LastError)
	}
	var errPtr *string
	if errMsg != "" {
		errPtr = &errMsg
	}

	return t3ThreadShowResponse{
		Thread:          entry,
		Messages:        msgs,
		WorkItems:       workItems,
		Plans:           plans,
		TurnDiffs:       turnDiffs,
		PendingRequests: pending,
		OmittedMessages: omittedMsgs,
		Error:           errPtr,
	}, nil
}
