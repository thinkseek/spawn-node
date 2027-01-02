package agentexec

import (
	"context"
	"encoding/json"
	"errors"
	"sort"
	"strconv"
	"strings"
	"time"
)

const (
	t3ThreadSubMaxBytes = 256 << 10
	t3ThreadSubMaxItems = 512
)

type t3ProjectEntry struct {
	ID            string `json:"id"`
	Title         string `json:"title"`
	WorkspaceRoot string `json:"workspaceRoot"`
}
type t3SubState uint8

const (
	t3SubPending     t3SubState = iota // disconnected or awaiting initial snapshot
	t3SubReady                         // synchronized snapshot/delta stream is hot
	t3SubNeedsResync                   // drift or cap exceeded; needs projection resync
	t3SubResyncing                     // resync RPC in flight
)

type t3ThreadSub struct {
	threadID, reqID            string
	connGen                    uint64
	want                       bool
	state                      t3SubState
	hasSeq                     bool
	lastSeq                    uint64
	pendingBytes, pendingCount int
	resp                       t3ThreadShowResponse
	notify                     chan struct{}
}

func (s *t3ThreadSub) notifyLocked() {
	if s != nil && s.notify != nil {
		select {
		case s.notify <- struct{}{}:
		default:
		}
	}
}
func t3UTF16Len(s string) int {
	n := 0
	for _, r := range s {
		if r > 0xFFFF {
			n += 2
		} else {
			n++
		}
	}
	return n
}
func buildThreadSubFrame(threadID, reqID string, afterSeq uint64, hasAfter bool) ([]byte, error) {
	p := map[string]any{"threadId": threadID, "acceptBoundedSnapshot": true, "acceptDeferredWork": true, "acceptDeferredTurns": true, "acceptCompactTurnItems": true, "acceptDedupedBodies": true, "acceptTextDeltas": true, "acceptCompactItemBodies": true, "acceptPrunedOffWindowMessages": true}
	if hasAfter && afterSeq > 0 {
		p["afterSequence"] = afterSeq
	}
	return json.Marshal(map[string]any{"_tag": "Request", "id": reqID, "tag": "orchestration.subscribeThread", "payload": p, "headers": []any{}})
}
func t3Upsert[T any](items []T, match func(T) bool, val T, limit int) ([]T, bool) {
	out := append([]T(nil), items...)
	for i := range out {
		if match(out[i]) {
			out[i] = val
			return out, false
		}
	}
	out = append(out, val)
	trimmed := false
	if limit > 0 && len(out) > limit {
		out, trimmed = out[len(out)-limit:], true
	}
	return out, trimmed
}
func (c *t3WSClient) EnsureThreadSubscription(ctx context.Context, threadID string) error {
	if threadID == "" {
		return errors.New("empty t3 thread id")
	}
	conn, _, err := c.ensureConnected(ctx)
	if err != nil {
		return err
	}
	c.mu.Lock()
	sub := c.threadSubs[threadID]
	if sub == nil {
		sub = &t3ThreadSub{threadID: threadID, notify: make(chan struct{}, 1)}
		c.threadSubs[threadID] = sub
	}
	sub.want = true
	if sub.reqID != "" && sub.connGen == conn.gen {
		gen := sub.connGen
		retry := sub.state == t3SubNeedsResync
		if retry {
			sub.state = t3SubResyncing
		}
		c.mu.Unlock()
		if retry {
			go c.resyncThreadSub(threadID, gen)
		}
		return nil
	}
	if sub.reqID != "" {
		delete(c.threadReqIndex, sub.reqID)
	}
	reqID := strconv.FormatUint(c.reqSeq.Add(1), 10)
	sub.reqID, sub.connGen, sub.hasSeq = reqID, conn.gen, false
	c.threadReqIndex[reqID] = threadID
	raw, merr := buildThreadSubFrame(threadID, reqID, 0, false)
	writer := conn.writer
	c.mu.Unlock()
	if merr != nil {
		return merr
	}
	if writer == nil {
		return errors.New("t3 ws writer unavailable")
	}
	if err := writer.EnqueueRequest(ctx, raw); err != nil {
		c.mu.Lock()
		if sub.reqID == reqID {
			sub.state, sub.reqID = t3SubPending, ""
			delete(c.threadReqIndex, reqID)
			sub.notifyLocked()
		}
		c.mu.Unlock()
		return err
	}
	return nil
}
func (c *t3WSClient) HotThreadProjection(threadID string) (t3ThreadShowResponse, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	sub := c.threadSubs[threadID]
	if sub == nil || sub.state != t3SubReady {
		return t3ThreadShowResponse{}, false
	}
	return sub.resp, true
}
func (c *t3WSClient) ThreadSubscriptionNotify(threadID string) (<-chan struct{}, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	sub := c.threadSubs[threadID]
	if sub == nil {
		return nil, false
	}
	return sub.notify, true
}
func (c *t3WSClient) ThreadSubscriptionReady(threadID string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	sub := c.threadSubs[threadID]
	return sub != nil && sub.state == t3SubReady
}
func (c *t3WSClient) resetThreadSubLocked(sub *t3ThreadSub) {
	if sub.reqID != "" {
		delete(c.threadReqIndex, sub.reqID)
	}
	sub.reqID = ""
	sub.state, sub.hasSeq = t3SubPending, false
	sub.notifyLocked()
}
func (c *t3WSClient) markThreadSubsDisconnectedLocked(gen uint64) {
	for _, sub := range c.threadSubs {
		if sub.connGen == gen {
			c.resetThreadSubLocked(sub)
		}
	}
}
func (c *t3WSClient) resubscribeThreadSubsOnConn(conn *t3WSConn, gen uint64) {
	c.mu.Lock()
	var ids []string
	for tid, sub := range c.threadSubs {
		if !sub.want || (sub.reqID != "" && sub.connGen == gen) {
			continue
		}
		c.resetThreadSubLocked(sub)
		ids = append(ids, tid)
	}
	c.mu.Unlock()
	if len(ids) == 0 {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	for _, tid := range ids {
		_ = c.EnsureThreadSubscription(ctx, tid)
	}
}
func (c *t3WSClient) handleThreadChunk(reqID string, conn *t3WSConn, f t3RPCFrame) bool {
	c.mu.Lock()
	tid, ok := c.threadReqIndex[reqID]
	sub := c.threadSubs[tid]
	active := ok && sub != nil && sub.reqID == reqID && sub.connGen == conn.gen
	c.mu.Unlock()
	if !active {
		return ok
	}
	if f.Tag == "Chunk" {
		if c.applyThreadChunks(sub, reqID, conn.gen, f.Values) == nil && conn.writer != nil {
			_ = conn.writer.EnqueueAck(reqID)
		}
		c.mu.Lock()
		need := sub.state == t3SubNeedsResync && sub.want && sub.reqID == reqID && sub.connGen == conn.gen
		if need {
			sub.state = t3SubResyncing
		}
		gen := sub.connGen
		c.mu.Unlock()
		if need {
			go c.resyncThreadSub(tid, gen)
		}
	} else if f.Tag == "Exit" {
		c.mu.Lock()
		if sub.reqID == reqID && sub.connGen == conn.gen {
			delete(c.threadReqIndex, reqID)
			sub.reqID, sub.state = "", t3SubPending
			sub.notifyLocked()
		}
		c.mu.Unlock()
	}
	return true
}
func (c *t3WSClient) applyThreadChunks(sub *t3ThreadSub, reqID string, connGen uint64, values []json.RawMessage) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if sub == nil || !sub.want || sub.state == t3SubNeedsResync || sub.state == t3SubResyncing || sub.reqID != reqID || sub.connGen != connGen {
		return nil
	}
	resp, changed := sub.resp, false
	resync := func() {
		sub.state, sub.pendingBytes, sub.pendingCount = t3SubNeedsResync, 0, 0
		changed = true
	}
	for _, raw := range values {
		var it struct {
			Kind             string          `json:"kind"`
			Sequence         uint64          `json:"sequence"`
			SnapshotSequence uint64          `json:"snapshotSequence"`
			Projection       json.RawMessage `json:"projection"`
			Event            *struct {
				Type    string          `json:"type"`
				Payload json.RawMessage `json:"payload"`
			} `json:"event"`
			Target, ID, Chunk, UpdatedAt, EventType string
			Offset                                  int64
			Done                                    bool
		}
		if err := json.Unmarshal(raw, &it); err != nil {
			return err
		}
		seqOK := sub.hasSeq && it.Sequence == sub.lastSeq+1
		switch it.Kind {
		case "snapshot":
			parsed, err := c.parseThreadProjectionSnapshotLocked(it.Projection, sub.threadID)
			if err != nil {
				return err
			}
			resp, sub.resp, sub.lastSeq, sub.hasSeq = parsed, parsed, it.SnapshotSequence, it.SnapshotSequence > 0
			sub.state, sub.pendingBytes, sub.pendingCount = t3SubReady, 0, 0
			changed = true
		case "synchronized":
		case "event":
			if !seqOK {
				resync()
				break
			}
			if it.Event == nil {
				sub.lastSeq = it.Sequence
				break
			}
			ok, evChanged := c.applyThreadEventLocked(&resp, it.Event.Type, it.Event.Payload)
			if !ok {
				resync()
				break
			}
			sub.lastSeq, sub.pendingCount, sub.pendingBytes = it.Sequence, sub.pendingCount+1, sub.pendingBytes+len(it.Event.Payload)
			changed = changed || evChanged
		case "text-delta":
			if !seqOK || !applyThreadTextDelta(&resp, it.Target, it.ID, it.Offset, it.Chunk, it.Done, it.UpdatedAt) {
				resync()
				break
			}
			sub.lastSeq, sub.pendingCount, sub.pendingBytes = it.Sequence, sub.pendingCount+1, sub.pendingBytes+len(it.Chunk)
			changed = true
		case "unknown-event":
			if !seqOK {
				resync()
				break
			}
			sub.lastSeq, sub.pendingCount = it.Sequence, sub.pendingCount+1
		default:
			continue
		}
		if sub.state == t3SubNeedsResync {
			break
		}
		if sub.pendingBytes > c.maxSubBytes || sub.pendingCount > c.maxSubItems {
			resync()
			break
		}
	}
	sub.resp = resp
	if sub.state == t3SubNeedsResync || changed {
		sub.notifyLocked()
	}
	return nil
}
func applyThreadTextDelta(resp *t3ThreadShowResponse, target, id string, offset int64, chunk string, done bool, updatedAt string) bool {
	switch target {
	case "message":
		for i := range resp.Messages {
			if resp.Messages[i].ID != id {
				continue
			}
			if int64(t3UTF16Len(resp.Messages[i].Text)) != offset {
				return false
			}
			msgs := append([]t3ThreadMessage(nil), resp.Messages...)
			msgs[i].Text += chunk
			msgs[i].Streaming = msgs[i].Streaming && !done
			if updatedAt != "" {
				msgs[i].UpdatedAt = updatedAt
			}
			resp.Messages = msgs
			return true
		}
	case "turn-item":
		for i := range resp.WorkItems {
			if resp.WorkItems[i].ID != id {
				continue
			}
			if int64(t3UTF16Len(resp.WorkItems[i].Detail)) != offset {
				return false
			}
			items := append([]t3WorkItem(nil), resp.WorkItems...)
			items[i].Detail += chunk
			resp.WorkItems = items
			return true
		}
	case "plan":
		for i := range resp.Plans {
			if resp.Plans[i].ID != id {
				continue
			}
			if int64(t3UTF16Len(resp.Plans[i].Markdown)) != offset {
				return false
			}
			plans := append([]t3Plan(nil), resp.Plans...)
			plans[i].Markdown += chunk
			resp.Plans = plans
			return true
		}
	}
	return false
}
func (c *t3WSClient) resyncThreadSub(threadID string, gen uint64) {
	ctx, cancel := context.WithTimeout(context.Background(), t3WSRPCTimeout)
	defer cancel()
	resp, err := c.GetThreadProjection(ctx, threadID)
	c.mu.Lock()
	sub := c.threadSubs[threadID]
	if sub == nil || !sub.want || sub.connGen != gen || sub.state != t3SubResyncing {
		if sub != nil && sub.connGen == gen && sub.state == t3SubResyncing {
			sub.state = t3SubPending
		}
		c.mu.Unlock()
		return
	}
	if err != nil {
		sub.state = t3SubNeedsResync
		sub.notifyLocked()
		c.mu.Unlock()
		return
	}
	sub.resp, sub.state = resp, t3SubReady
	sub.hasSeq, sub.lastSeq, sub.pendingBytes, sub.pendingCount = false, 0, 0, 0
	conn := c.conn
	if conn == nil || conn.gen != sub.connGen {
		sub.state = t3SubPending
		sub.notifyLocked()
		c.mu.Unlock()
		return
	}
	if sub.reqID != "" {
		delete(c.threadReqIndex, sub.reqID)
	}
	reqID := strconv.FormatUint(c.reqSeq.Add(1), 10)
	sub.reqID, sub.connGen = reqID, conn.gen
	c.threadReqIndex[reqID] = threadID
	raw, merr := buildThreadSubFrame(threadID, reqID, 0, false)
	writer := conn.writer
	sub.notifyLocked()
	c.mu.Unlock()
	if merr != nil || writer == nil || writer.EnqueueRequest(ctx, raw) != nil {
		c.mu.Lock()
		if sub.reqID == reqID {
			delete(c.threadReqIndex, reqID)
			sub.reqID, sub.state = "", t3SubPending
			sub.notifyLocked()
		}
		c.mu.Unlock()
	}
}

type t3ProjectionWire struct {
	Thread           t3ShellThreadWire  `json:"thread"`
	Runs             []t3ProjRun        `json:"runs"`
	Subagents        []t3ProjSubagent   `json:"subagents"`
	RuntimeRequests  []t3ProjRuntimeReq `json:"runtimeRequests"`
	Messages         []t3ThreadMessage  `json:"messages"`
	TurnItems        []json.RawMessage  `json:"turnItems"`
	VisibleTurnItems []json.RawMessage  `json:"visibleTurnItems"`
	Plans            []t3Plan           `json:"plans"`
}
type t3ProjRun struct{ ID, Status, RequestedAt, StartedAt, WorkStartedAt, CompletedAt string }
type t3ProjSubagent struct{ ID, Status, Title string }
type t3ProjRuntimeReq struct{ ID, Kind, Status, Prompt string }

func (c *t3WSClient) parseThreadProjectionSnapshotLocked(raw json.RawMessage, threadID string) (t3ThreadShowResponse, error) {
	var proj t3ProjectionWire
	if err := json.Unmarshal(raw, &proj); err != nil {
		return t3ThreadShowResponse{}, err
	}
	if proj.Thread.ID == "" {
		proj.Thread.ID = threadID
	}
	entry := proj.Thread.toEntry()
	activeRun, activeStarted, latestStatus := "", "", ""
	for _, r := range proj.Runs {
		latestStatus = r.Status
		if isActiveT3RunStatus(r.Status) {
			activeRun, activeStarted = r.ID, t3FirstNonEmpty(r.StartedAt, r.RequestedAt, r.WorkStartedAt)
		}
	}
	var pending []t3PendingRequest
	for _, rr := range proj.RuntimeRequests {
		if (rr.Status == "pending" || rr.Status == "") && len(pending) < 16 {
			entry.WaitingForInput = true
			if entry.PendingRequestKind == "" && strings.TrimSpace(rr.Kind) != "" {
				entry.PendingRequestKind = strings.TrimSpace(rr.Kind)
			}
			pending = append(pending, t3PendingRequest{ID: rr.ID, Kind: rr.Kind, Prompt: t3Scrub(rr.Prompt, 2048)})
		}
	}
	if len(proj.Runs) > 0 {
		entry.ActiveRunID, entry.ActiveRunStartedAt = activeRun, activeStarted
		switch {
		case activeRun != "" && entry.WaitingForInput:
			entry.Status = "waiting"
		case activeRun != "":
			entry.Status = "running"
		case entry.WaitingForInput:
			entry.Status = "waiting"
		case entry.RunningSubagentCount > 0 || entry.AwaitedBackgroundTasks > 0 || entry.BlockedOnThreadWait:
			entry.Status = "running"
		case latestStatus == "failed":
			entry.Status = "failed"
		default:
			entry.Status = "idle"
		}
	} else {
		normalizeT3EntryStatus(&entry)
	}
	if len(proj.Subagents) > 0 {
		entry.RunningSubagentCount = 0
		for _, sa := range proj.Subagents {
			if isActiveT3RunStatus(sa.Status) {
				entry.RunningSubagentCount++
			}
		}
	}
	msgs := make([]t3ThreadMessage, 0, len(proj.Messages))
	for _, m := range proj.Messages {
		classifySyntheticT3Message(&m)
		msgs = append(msgs, m)
	}
	sort.SliceStable(msgs, func(i, j int) bool {
		ti, oki := parseT3TimeMs(msgs[i].CreatedAt)
		tj, okj := parseT3TimeMs(msgs[j].CreatedAt)
		if oki && okj && ti != tj {
			return ti < tj
		}
		return oki && okj && ti == tj && t3RoleRank(msgs[i].Role) < t3RoleRank(msgs[j].Role)
	})
	omitted := 0
	if len(msgs) > t3MaxProjectionMsgs {
		omitted, msgs = len(msgs)-t3MaxProjectionMsgs, msgs[len(msgs)-t3MaxProjectionMsgs:]
	}
	turnItems := proj.TurnItems
	if len(turnItems) == 0 {
		turnItems = proj.VisibleTurnItems
	}
	var workItems []t3WorkItem
	for _, rawTI := range turnItems {
		if wi, ok := t3TurnItemWireToWorkItem(rawTI); ok && len(workItems) < t3MaxWorkItemsInitial {
			workItems = append(workItems, wi)
		}
	}
	var plans []t3Plan
	for _, pl := range proj.Plans {
		if (pl.Kind == "proposed_plan" || pl.Kind == "todo_list") && len(plans) < t3MaxPlansInitial {
			plans = append(plans, pl)
		}
	}
	if cached, ok := c.threads[threadID]; ok {
		for _, pair := range [][2]*string{{&entry.Title, &cached.Title}, {&entry.ProviderInstanceID, &cached.ProviderInstanceID}, {&entry.Model, &cached.Model}, {&entry.Branch, &cached.Branch}, {&entry.WorktreePath, &cached.WorktreePath}, {&entry.RuntimeMode, &cached.RuntimeMode}, {&entry.InteractionMode, &cached.InteractionMode}, {&entry.UpdatedAt, &cached.UpdatedAt}} {
			if *pair[0] == "" {
				*pair[0] = *pair[1]
			}
		}
	}
	if entry.ItemCount == 0 {
		entry.ItemCount = max(len(turnItems), len(proj.Messages))
	}
	if entry.ThreadID != "" {
		c.threads[entry.ThreadID] = entry
	}
	return t3ThreadShowResponse{Thread: entry, Messages: msgs, WorkItems: workItems, Plans: plans, PendingRequests: pending, OmittedMessages: omitted}, nil
}
func t3FirstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if v != "" {
			return v
		}
	}
	return ""
}
func t3TurnItemWireToWorkItem(raw json.RawMessage) (t3WorkItem, bool) {
	var ti struct {
		ID, RunID, Type, Status, Title, Text, FileName, DiffStr, ToolName, ViewedImagePath, Result, Progress, Prompt, Summary, Message, StartedAt, CompletedAt, Pattern string
		Additions, Deletions                                                                                                                                            int
		Input, Output, Failure                                                                                                                                          json.RawMessage
		ExitCode                                                                                                                                                        *int
	}
	if json.Unmarshal(raw, &ti) != nil {
		return t3WorkItem{}, false
	}
	switch ti.Type {
	case "reasoning", "command_execution", "file_change", "file_search", "web_search", "dynamic_tool", "subagent", "error", "system_notice", "notification", "compaction":
	default:
		return t3WorkItem{}, false
	}
	wi := t3WorkItem{ID: ti.ID, RunID: ti.RunID, Type: ti.Type, Status: normalizeWorkItemStatus(ti.Status), Title: t3Scrub(ti.Title, 256), StartedAt: ti.StartedAt, CompletedAt: ti.CompletedAt}
	switch ti.Type {
	case "reasoning":
		wi.Detail = t3ScrubMarkdown(ti.Text, 4096)
	case "command_execution":
		wi.Command, wi.ExitCode, wi.Detail = t3Scrub(t3RawJSONToString(ti.Input), 1024), ti.ExitCode, t3ScrubMarkdown(t3RawJSONToString(ti.Output), 4096)
	case "file_change":
		wi.FilePath, wi.Additions, wi.Deletions, wi.Detail = t3Scrub(ti.FileName, 512), ti.Additions, ti.Deletions, t3ScrubMarkdown(ti.DiffStr, 4096)
	case "file_search":
		wi.Title, wi.Detail = t3FirstNonEmpty(wi.Title, t3Scrub(ti.Pattern, 256)), t3ScrubMarkdown(ti.Pattern, 2048)
	case "dynamic_tool":
		wi.ToolName, wi.FilePath = t3Scrub(ti.ToolName, 256), t3Scrub(ti.ViewedImagePath, 512)
		wi.Detail = t3ScrubMarkdown(t3FirstNonEmpty(t3RawJSONToString(ti.Output), t3RawJSONToString(ti.Input)), 4096)
	case "subagent":
		wi.ToolName, wi.Detail = t3Scrub(ti.Result, 128), t3ScrubMarkdown(t3FirstNonEmpty(ti.Result, ti.Progress, ti.Prompt), 4096)
	case "error":
		cls, fmsg := parseT3Failure(ti.Failure)
		wi.Title, wi.Detail = t3FirstNonEmpty(wi.Title, t3Scrub(cls, 256)), t3ScrubMarkdown(t3FirstNonEmpty(fmsg, ti.Message), 2048)
	case "system_notice":
		wi.Detail = t3ScrubMarkdown(ti.Message, 2048)
	case "notification":
		wi.Title, wi.Detail = t3FirstNonEmpty(wi.Title, t3Scrub(ti.Summary, 256)), t3ScrubMarkdown(ti.Summary, 2048)
	case "compaction":
		wi.Detail = t3ScrubMarkdown(ti.Summary, 2048)
	}
	return wi, true
}
func (c *t3WSClient) applyThreadEventLocked(resp *t3ThreadShowResponse, eventType string, payload json.RawMessage) (bool, bool) {
	lo := strings.ToLower(eventType)
	switch {
	case eventType == "thread.created" || (strings.HasPrefix(lo, "thread.") && !strings.HasPrefix(lo, "thread.pull") && !strings.HasPrefix(lo, "thread.visit")):
		var tw t3ShellThreadWire
		if json.Unmarshal(payload, &tw) != nil || tw.ID == "" {
			return true, false
		}
		ent := tw.toEntry()
		ent.Archived = ent.Archived || strings.Contains(lo, "archived") || strings.Contains(lo, "deleted")
		resp.Thread = ent
		c.threads[ent.ThreadID] = ent
		return true, true
	case eventType == "run.created" || eventType == "run.updated":
		var r struct{ ID, Status string }
		if json.Unmarshal(payload, &r) != nil || r.ID == "" {
			return true, false
		}
		if isActiveT3RunStatus(r.Status) {
			resp.Thread.ActiveRunID, resp.Thread.ActivityRunStatus, resp.Thread.Status = r.ID, r.Status, "running"
			if resp.Thread.WaitingForInput {
				resp.Thread.Status = "waiting"
			}
		} else if resp.Thread.ActiveRunID == "" || resp.Thread.ActiveRunID == r.ID {
			resp.Thread.ActiveRunID, resp.Thread.ActivityRunStatus, resp.Thread.Status = "", "", "idle"
			if resp.Thread.WaitingForInput {
				resp.Thread.Status = "waiting"
			} else if r.Status == "failed" {
				resp.Thread.Status = "failed"
			}
		}
		return true, true
	case eventType == "message.updated":
		var m t3ThreadMessage
		if json.Unmarshal(payload, &m) != nil || m.ID == "" {
			return false, false
		}
		classifySyntheticT3Message(&m)
		msgs, trimmed := t3Upsert(resp.Messages, func(x t3ThreadMessage) bool { return x.ID == m.ID }, m, t3MaxProjectionMsgs)
		if trimmed {
			resp.OmittedMessages++
		}
		resp.Messages = msgs
		return true, true
	case eventType == "turn-item.updated":
		wi, ok := t3TurnItemWireToWorkItem(payload)
		if !ok || wi.ID == "" {
			return true, false
		}
		resp.WorkItems, _ = t3Upsert(resp.WorkItems, func(x t3WorkItem) bool { return x.ID == wi.ID }, wi, t3MaxWorkItemsInitial)
		return true, true
	case eventType == "runtime-request.updated":
		var rr t3ProjRuntimeReq
		if json.Unmarshal(payload, &rr) != nil || rr.ID == "" {
			return true, false
		}
		if rr.Status == "pending" || rr.Status == "" {
			resp.PendingRequests, _ = t3Upsert(resp.PendingRequests, func(x t3PendingRequest) bool { return x.ID == rr.ID }, t3PendingRequest{ID: rr.ID, Kind: rr.Kind, Prompt: t3Scrub(rr.Prompt, 2048)}, 16)
			resp.Thread.WaitingForInput = true
			if resp.Thread.Status != "idle" && resp.Thread.Status != "failed" {
				resp.Thread.Status = "waiting"
			}
		} else {
			var out []t3PendingRequest
			for _, p := range resp.PendingRequests {
				if p.ID != rr.ID {
					out = append(out, p)
				}
			}
			resp.PendingRequests, resp.Thread.WaitingForInput = out, false
			if resp.Thread.Status == "waiting" {
				normalizeT3EntryStatus(&resp.Thread)
			}
		}
		return true, true
	case eventType == "plan.updated":
		var pl t3Plan
		if json.Unmarshal(payload, &pl) != nil || pl.ID == "" || (pl.Kind != "proposed_plan" && pl.Kind != "todo_list") {
			return true, false
		}
		resp.Plans, _ = t3Upsert(resp.Plans, func(x t3Plan) bool { return x.ID == pl.ID }, pl, 0)
		return true, true
	default:
		return true, false
	}
}
