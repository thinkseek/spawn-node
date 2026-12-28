package agentexec

import (
	"bytes"
	"encoding/json"
	"strings"

	"github.com/thinkseek/spawn-node/agentobs"
)

const (
	t3SnapshotJSONMaxBytes = 112 * 1024
	t3MaxWorkItemsCompact  = 24
	t3MaxTurnDiffsCompact  = 6
)

func t3Scrub(s string, maxBytes int) string {
	return agentobs.TruncateUTF8(agentobs.RedactString(strings.TrimSpace(s)), maxBytes)
}

func t3ScrubMarkdown(s string, maxBytes int) string {
	return TruncateMarkdownFenceSafe(agentobs.RedactString(strings.TrimSpace(s)), maxBytes)
}

func t3RawJSONToString(raw json.RawMessage) string {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return ""
	}
	if trimmed[0] == '"' {
		var s string
		if json.Unmarshal(trimmed, &s) == nil {
			return s
		}
	}
	var compact bytes.Buffer
	if json.Compact(&compact, trimmed) == nil {
		return compact.String()
	}
	return string(trimmed)
}

func parseFenceLine(line string) (ch byte, n int, canClose bool) {
	line = strings.TrimSuffix(line, "\r")
	spaces := 0
	for spaces < len(line) && line[spaces] == ' ' && spaces < 3 {
		spaces++
	}
	rest := line[spaces:]
	if len(rest) < 3 || (rest[0] != '`' && rest[0] != '~') {
		return 0, 0, false
	}
	ch = rest[0]
	for n < len(rest) && rest[n] == ch {
		n++
	}
	if n < 3 {
		return 0, 0, false
	}
	after := rest[n:]
	if ch == '`' && strings.IndexByte(after, '`') >= 0 {
		return 0, 0, false
	}
	canClose = strings.Trim(after, " \t") == ""
	return ch, n, canClose
}

// TruncateMarkdownFenceSafe trims Markdown or diff text to at most maxBytes on
// a UTF-8 rune and newline boundary while tracking open ``` / ~~~ code fences.
// Any fence still open at the cut point is closed with "\n…(truncated)\n<fence>"
// so truncated Markdown never breaks code blocks in downstream renderers.
func TruncateMarkdownFenceSafe(s string, maxBytes int) string {
	if maxBytes <= 0 {
		return ""
	}
	if len(s) <= maxBytes {
		return s
	}
	const plainSuffix = "\n…(truncated)"
	closingFor := func(ch byte, n int) string {
		if ch == 0 {
			return plainSuffix
		}
		if n > 16 {
			n = 16
		}
		return "\n…(truncated)\n" + strings.Repeat(string(ch), n)
	}

	var (
		openChar     byte
		openLen      int
		bestEnd      int
		bestHasLine  bool
		bestOpenChar byte
		bestOpenLen  int
		nextLineOff  int
		pos          int
	)
	for pos < len(s) {
		nl := strings.IndexByte(s[pos:], '\n')
		var line string
		var lineEnd, nextPos int
		if nl >= 0 {
			line = s[pos : pos+nl]
			lineEnd = pos + nl
			nextPos = lineEnd + 1
		} else {
			line = s[pos:]
			lineEnd = len(s)
			nextPos = len(s)
		}

		nextOpenChar, nextOpenLen := openChar, openLen
		if fch, fn, canClose := parseFenceLine(line); fch != 0 {
			if openChar == 0 {
				nextOpenChar, nextOpenLen = fch, fn
			} else if fch == openChar && fn >= openLen && canClose {
				nextOpenChar, nextOpenLen = 0, 0
			}
		}

		suf := closingFor(nextOpenChar, nextOpenLen)
		if lineEnd+len(suf) <= maxBytes {
			bestEnd = lineEnd
			bestHasLine = true
			bestOpenChar = nextOpenChar
			bestOpenLen = nextOpenLen
			nextLineOff = nextPos
			openChar, openLen = nextOpenChar, nextOpenLen
			pos = nextPos
			continue
		}
		break
	}

	if !bestHasLine {
		const inlineSuffix = "…(truncated)"
		firstLine := s
		if nl := strings.IndexByte(s, '\n'); nl >= 0 {
			firstLine = s[:nl]
		}
		if fch, _, _ := parseFenceLine(firstLine); fch != 0 {
			if len(inlineSuffix) <= maxBytes {
				return inlineSuffix
			}
			return agentobs.TruncateUTF8(inlineSuffix, maxBytes)
		}
		if maxBytes > len(inlineSuffix)+4 {
			return agentobs.TruncateUTF8(s, maxBytes-len(inlineSuffix)) + inlineSuffix
		}
		return agentobs.TruncateUTF8(s, maxBytes)
	}

	suf := closingFor(bestOpenChar, bestOpenLen)
	usable := maxBytes - len(suf)
	if nextLineOff < len(s) && bestEnd < usable/2 {
		rest := s[nextLineOff:]
		nextLine := rest
		if nl := strings.IndexByte(rest, '\n'); nl >= 0 {
			nextLine = rest[:nl]
		}
		if fch, _, _ := parseFenceLine(nextLine); fch == 0 {
			avail := maxBytes - nextLineOff - len(suf)
			if avail > 0 {
				partial := agentobs.TruncateUTF8(nextLine, avail)
				if len(partial) > 0 {
					return s[:nextLineOff] + partial + suf
				}
			}
		}
	}

	return s[:bestEnd] + suf
}

func scrubPendingRequests(in []t3PendingRequest) []t3PendingRequest {
	if len(in) == 0 {
		return nil
	}
	out := make([]t3PendingRequest, 0, min(len(in), 16))
	for _, pr := range in {
		if len(out) >= 16 {
			break
		}
		var opts []t3ApprovalOption
		if len(pr.Options) > 0 {
			opts = make([]t3ApprovalOption, 0, min(len(pr.Options), 16))
			for _, o := range pr.Options {
				if len(opts) >= 16 {
					break
				}
				opts = append(opts, t3ApprovalOption{
					Decision: o.Decision,
					Label:    t3Scrub(o.Label, 256),
					Warning:  t3Scrub(o.Warning, 512),
				})
			}
		}
		var qs []t3UserInputQuestion
		if len(pr.Questions) > 0 {
			qs = make([]t3UserInputQuestion, 0, min(len(pr.Questions), 16))
			for _, q := range pr.Questions {
				if len(qs) >= 16 {
					break
				}
				var qopts []t3UserInputOption
				if len(q.Options) > 0 {
					qopts = make([]t3UserInputOption, 0, min(len(q.Options), 16))
					for _, o := range q.Options {
						if len(qopts) >= 16 {
							break
						}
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
		}
		out = append(out, t3PendingRequest{
			ID:        pr.ID,
			Kind:      pr.Kind,
			Prompt:    t3Scrub(pr.Prompt, 2048),
			Reason:    t3Scrub(pr.Reason, 1024),
			Options:   opts,
			Questions: qs,
		})
	}
	return out
}

func buildT3SnapshotJSON(resp t3ThreadShowResponse) *string {
	return buildT3SnapshotJSONWithLimit(resp, t3SnapshotJSONMaxBytes)
}

func buildT3SnapshotJSONWithLimit(resp t3ThreadShowResponse, limit int) *string {
	if limit <= 0 {
		return nil
	}
	type wireMsg struct {
		ID          string                `json:"id,omitempty"`
		RunID       string                `json:"run_id,omitempty"`
		Role        string                `json:"role"`
		Kind        string                `json:"kind,omitempty"`
		Title       string                `json:"title,omitempty"`
		Text        string                `json:"text"`
		Streaming   bool                  `json:"streaming,omitempty"`
		CreatedAt   string                `json:"created_at,omitempty"`
		UpdatedAt   string                `json:"updated_at,omitempty"`
		Attachments []t3MessageAttachment `json:"attachments,omitempty"`
	}
	type wirePayload struct {
		SchemaVersion          int                `json:"schema_version"`
		Title                  string             `json:"title,omitempty"`
		Status                 string             `json:"status,omitempty"`
		ActiveRunID            string             `json:"active_run_id,omitempty"`
		RunningSubagentCount   int                `json:"running_subagent_count,omitempty"`
		PendingBackgroundTasks int                `json:"pending_background_tasks,omitempty"`
		Model                  string             `json:"model,omitempty"`
		Error                  string             `json:"error,omitempty"`
		Branch                 string             `json:"branch,omitempty"`
		WorktreePath           string             `json:"worktree_path,omitempty"`
		RuntimeMode            string             `json:"runtime_mode,omitempty"`
		InteractionMode        string             `json:"interaction_mode,omitempty"`
		LiveActivity           string             `json:"live_activity,omitempty"`
		ActiveRunStartedAt     string             `json:"active_run_started_at,omitempty"`
		OmittedMessages        int                `json:"omitted_messages,omitempty"`
		Messages               []wireMsg          `json:"messages"`
		WorkItems              []t3WorkItem       `json:"work_items,omitempty"`
		Plans                  []t3Plan           `json:"plans,omitempty"`
		TurnDiffs              []t3TurnDiff       `json:"turn_diffs,omitempty"`
		PendingRequests        []t3PendingRequest `json:"pending_requests,omitempty"`
	}

	msgs := make([]wireMsg, 0, len(resp.Messages))
	for _, m := range resp.Messages {
		txt := t3ScrubMarkdown(m.Text, 8192)
		var atts []t3MessageAttachment
		if len(m.Attachments) > 0 {
			atts = make([]t3MessageAttachment, 0, min(len(m.Attachments), 16))
			for _, a := range m.Attachments {
				if len(atts) >= 16 {
					break
				}
				kind := a.Kind
				if kind == "" {
					kind = a.Type
				}
				atts = append(atts, t3MessageAttachment{
					Name:     t3Scrub(a.Name, 256),
					Kind:     t3Scrub(kind, 64),
					MimeType: t3Scrub(a.MimeType, 128),
				})
			}
		}
		if txt == "" && len(atts) == 0 {
			continue
		}
		msgs = append(msgs, wireMsg{
			ID:          m.ID,
			RunID:       m.RunID,
			Role:        m.Role,
			Kind:        t3Scrub(m.Kind, 64),
			Title:       t3Scrub(m.Title, 200),
			Text:        txt,
			Streaming:   m.Streaming,
			CreatedAt:   m.CreatedAt,
			UpdatedAt:   m.UpdatedAt,
			Attachments: atts,
		})
	}

	workItems := make([]t3WorkItem, 0, len(resp.WorkItems))
	for _, wi := range resp.WorkItems {
		workItems = append(workItems, t3WorkItem{
			ID:          wi.ID,
			RunID:       wi.RunID,
			Type:        wi.Type,
			Status:      wi.Status,
			Title:       t3Scrub(wi.Title, 256),
			ToolName:    t3Scrub(wi.ToolName, 256),
			Command:     t3Scrub(wi.Command, 1024),
			FilePath:    t3Scrub(wi.FilePath, 512),
			Additions:   wi.Additions,
			Deletions:   wi.Deletions,
			ExitCode:    wi.ExitCode,
			Detail:      t3ScrubMarkdown(wi.Detail, 4096),
			StartedAt:   wi.StartedAt,
			CompletedAt: wi.CompletedAt,
		})
	}

	plans := make([]t3Plan, 0, len(resp.Plans))
	for _, pl := range resp.Plans {
		steps := make([]t3PlanStep, 0, min(len(pl.Steps), 64))
		for _, st := range pl.Steps {
			if len(steps) >= 64 {
				break
			}
			steps = append(steps, t3PlanStep{
				ID:     st.ID,
				Text:   t3Scrub(st.Text, 512),
				Status: st.Status,
			})
		}
		plans = append(plans, t3Plan{
			ID:       pl.ID,
			RunID:    pl.RunID,
			Kind:     pl.Kind,
			Status:   pl.Status,
			Title:    t3Scrub(pl.Title, 256),
			Markdown: t3ScrubMarkdown(pl.Markdown, 8192),
			Steps:    steps,
		})
	}

	turnDiffs := make([]t3TurnDiff, 0, len(resp.TurnDiffs))
	for _, td := range resp.TurnDiffs {
		var files []t3TurnDiffFile
		if len(td.Files) > 0 {
			files = make([]t3TurnDiffFile, 0, min(len(td.Files), 32))
			for _, f := range td.Files {
				if len(files) >= 32 {
					break
				}
				files = append(files, t3TurnDiffFile{
					Path:      t3Scrub(f.Path, 512),
					Additions: f.Additions,
					Deletions: f.Deletions,
				})
			}
		}
		turnDiffs = append(turnDiffs, t3TurnDiff{
			RunID:      td.RunID,
			FilesCount: td.FilesCount,
			Additions:  td.Additions,
			Deletions:  td.Deletions,
			Files:      files,
		})
	}

	model := resp.Thread.Model
	if model != "" && resp.Thread.ProviderInstanceID != "" {
		model = resp.Thread.ProviderInstanceID + "/" + model
	}
	errStr := ""
	if resp.Error != nil {
		errStr = t3Scrub(*resp.Error, 512)
	}
	p := wirePayload{
		SchemaVersion:          2,
		Title:                  t3Scrub(resp.Thread.Title, 256),
		Status:                 resp.Thread.Status,
		ActiveRunID:            resp.Thread.ActiveRunID,
		RunningSubagentCount:   resp.Thread.RunningSubagentCount,
		PendingBackgroundTasks: resp.Thread.AwaitedBackgroundTasks,
		Model:                  t3Scrub(model, 256),
		Error:                  errStr,
		Branch:                 t3Scrub(resp.Thread.Branch, 256),
		WorktreePath:           t3Scrub(resp.Thread.WorktreePath, 512),
		RuntimeMode:            t3Scrub(resp.Thread.RuntimeMode, 64),
		InteractionMode:        t3Scrub(resp.Thread.InteractionMode, 64),
		LiveActivity:           t3Scrub(resp.LiveActivity, 256),
		ActiveRunStartedAt:     resp.Thread.ActiveRunStartedAt,
		OmittedMessages:        resp.OmittedMessages,
		Messages:               msgs,
		WorkItems:              workItems,
		Plans:                  plans,
		TurnDiffs:              turnDiffs,
		PendingRequests:        scrubPendingRequests(resp.PendingRequests),
	}

	marshalFit := func() (*string, bool) {
		b, err := json.Marshal(p)
		if err != nil {
			return nil, false
		}
		if len(b) <= limit {
			s := string(b)
			return &s, true
		}
		return nil, false
	}

	if s, ok := marshalFit(); ok {
		return s
	}

	latestRunID := resp.Thread.ActiveRunID
	if latestRunID == "" {
		for i := len(p.Messages) - 1; i >= 0 && latestRunID == ""; i-- {
			latestRunID = p.Messages[i].RunID
		}
		for i := len(p.WorkItems) - 1; i >= 0 && latestRunID == ""; i-- {
			latestRunID = p.WorkItems[i].RunID
		}
		for i := len(p.Plans) - 1; i >= 0 && latestRunID == ""; i-- {
			latestRunID = p.Plans[i].RunID
		}
		for i := len(p.TurnDiffs) - 1; i >= 0 && latestRunID == ""; i-- {
			latestRunID = p.TurnDiffs[i].RunID
		}
	}

	// Ladder Step 1: shrink older work_items[*].detail and plans[*].markdown to 256 B (keeping latest run intact).
	for i := range p.WorkItems {
		isLatest := (latestRunID != "" && p.WorkItems[i].RunID == latestRunID) || (latestRunID == "" && i >= len(p.WorkItems)-4)
		if !isLatest && len(p.WorkItems[i].Detail) > 256 {
			p.WorkItems[i].Detail = TruncateMarkdownFenceSafe(p.WorkItems[i].Detail, 256)
		}
	}
	for i := range p.Plans {
		isLatest := (latestRunID != "" && p.Plans[i].RunID == latestRunID) || (latestRunID == "" && i == len(p.Plans)-1)
		if !isLatest && len(p.Plans[i].Markdown) > 256 {
			p.Plans[i].Markdown = TruncateMarkdownFenceSafe(p.Plans[i].Markdown, 256)
		}
	}
	if s, ok := marshalFit(); ok {
		return s
	}

	// Ladder Step 2: drop oldest work_items (keep latest 24) and oldest turn_diffs (keep latest 6).
	if len(p.WorkItems) > t3MaxWorkItemsCompact {
		p.WorkItems = p.WorkItems[len(p.WorkItems)-t3MaxWorkItemsCompact:]
	}
	if len(p.TurnDiffs) > t3MaxTurnDiffsCompact {
		p.TurnDiffs = p.TurnDiffs[len(p.TurnDiffs)-t3MaxTurnDiffsCompact:]
	}
	if s, ok := marshalFit(); ok {
		return s
	}

	// Ladder Step 2b: shrink remaining details/markdown to 256 B and bound auxiliary slices before dropping messages.
	for i := range p.WorkItems {
		if len(p.WorkItems[i].Detail) > 256 {
			p.WorkItems[i].Detail = TruncateMarkdownFenceSafe(p.WorkItems[i].Detail, 256)
		}
	}
	for i := range p.Plans {
		if len(p.Plans[i].Markdown) > 256 {
			p.Plans[i].Markdown = TruncateMarkdownFenceSafe(p.Plans[i].Markdown, 256)
		}
	}
	if len(p.WorkItems) > 8 {
		p.WorkItems = p.WorkItems[len(p.WorkItems)-8:]
	}
	if len(p.TurnDiffs) > 3 {
		p.TurnDiffs = p.TurnDiffs[len(p.TurnDiffs)-3:]
	}
	if len(p.Plans) > 2 {
		p.Plans = p.Plans[len(p.Plans)-2:]
	}
	if s, ok := marshalFit(); ok {
		return s
	}

	// Ladder Step 3: drop oldest messages while tracking omitted_messages (always keep latest message + active streaming message).
	for len(p.Messages) > 1 {
		protectedIdx := len(p.Messages) - 1
		for i, m := range p.Messages {
			if m.Streaming {
				protectedIdx = i
				break
			}
		}
		if protectedIdx == 0 {
			break
		}
		drop := max(1, protectedIdx/2)
		p.Messages = p.Messages[drop:]
		p.OmittedMessages += drop
		if s, ok := marshalFit(); ok {
			return s
		}
	}

	// Ladder Step 4: truncate oversized remaining message(s) with TruncateMarkdownFenceSafe.
	for _, msgCap := range []int{4096, 2048, 1024, 512, 256, 128} {
		changed := false
		for i := range p.Messages {
			if len(p.Messages[i].Text) > msgCap {
				p.Messages[i].Text = TruncateMarkdownFenceSafe(p.Messages[i].Text, msgCap)
				changed = true
			}
		}
		if changed {
			if s, ok := marshalFit(); ok {
				return s
			}
		}
	}

	// Last-resort compaction: drop auxiliary lists while preserving pending_requests, metadata, and latest message.
	p.WorkItems = nil
	p.Plans = nil
	p.TurnDiffs = nil
	if s, ok := marshalFit(); ok {
		return s
	}
	for i := range p.PendingRequests {
		p.PendingRequests[i].Prompt = agentobs.TruncateUTF8(p.PendingRequests[i].Prompt, 256)
		p.PendingRequests[i].Reason = agentobs.TruncateUTF8(p.PendingRequests[i].Reason, 128)
	}
	if s, ok := marshalFit(); ok {
		return s
	}
	return nil
}
