package agentexec

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/thinkseek/spawn-node/agentobs"
	"github.com/thinkseek/spawn-node/proto"
	"io"
	"net"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

type t3WSConn struct {
	conn         net.Conn
	br           *bufio.Reader
	writeMu      sync.Mutex
	closed       bool
	gen          uint64
	writeTimeout time.Duration
	writer       *t3WSWriter
	lastPong     atomic.Int64
}

func dialT3WS(ctx context.Context, hostPort, bearerToken string) (*t3WSConn, error) {
	d := net.Dialer{Timeout: t3WSConnectTimeout}
	conn, err := d.DialContext(ctx, "tcp", hostPort)
	if err != nil {
		return nil, sanitizeT3Error(err, bearerToken)
	}
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		conn.Close()
		return nil, err
	}
	req := fmt.Sprintf("GET /ws?orchestrationProtocol=%s HTTP/1.1\r\nHost: %s\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: %s\r\nSec-WebSocket-Version: 13\r\nAuthorization: Bearer %s\r\n\r\n", t3WSProtocolVersion, hostPort, base64.StdEncoding.EncodeToString(nonce[:]), bearerToken)
	_ = conn.SetDeadline(t3NowFn().Add(t3WSConnectTimeout))
	if _, err := io.WriteString(conn, req); err != nil {
		conn.Close()
		return nil, sanitizeT3Error(err, bearerToken)
	}
	br := bufio.NewReaderSize(conn, 64*1024)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodGet})
	if err != nil {
		conn.Close()
		return nil, sanitizeT3Error(err, bearerToken)
	}
	if resp.StatusCode != http.StatusSwitchingProtocols {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		_ = resp.Body.Close()
		conn.Close()
		return nil, &t3WSUpgradeError{StatusCode: resp.StatusCode}
	}
	_ = conn.SetDeadline(time.Time{})
	return &t3WSConn{conn: conn, br: br}, nil
}
func (c *t3WSConn) Close() {
	if c.writeMu.TryLock() {
		if !c.closed {
			c.closed = true
			_ = c.writeFrameDeadlineLocked(0x8, []byte{0x03, 0xe8}, t3NowFn().Add(t3WSCloseWriteTimeout))
		}
		c.writeMu.Unlock()
		_ = c.conn.Close()
		return
	}
	_ = c.conn.Close()
	c.writeMu.Lock()
	c.closed = true
	c.writeMu.Unlock()
}
func (c *t3WSConn) SetReadDeadline(deadline time.Time) error {
	return c.conn.SetReadDeadline(deadline)
}
func (c *t3WSConn) writeOp(op byte, payload []byte) error {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	if c.closed {
		return net.ErrClosed
	}
	return c.writeFrameLocked(op, payload)
}
func (c *t3WSConn) WriteText(payload []byte) error { return c.writeOp(0x1, payload) }
func (c *t3WSConn) WritePing(payload []byte) error { return c.writeOp(0x9, payload) }
func (c *t3WSConn) WritePong(payload []byte) error { return c.writeOp(0xA, payload) }
func (c *t3WSConn) writeFrameLocked(op byte, payload []byte) error {
	timeout := c.writeTimeout
	if timeout <= 0 {
		timeout = t3WSWriteTimeout
	}
	return c.writeFrameDeadlineLocked(op, payload, t3NowFn().Add(timeout))
}
func (c *t3WSConn) writeFrameDeadlineLocked(op byte, payload []byte, deadline time.Time) error {
	if err := c.conn.SetWriteDeadline(deadline); err != nil {
		return err
	}
	hdr := []byte{0x80 | (op & 0x0f)}
	switch n := len(payload); {
	case n < 126:
		hdr = append(hdr, 0x80|byte(n))
	case n <= 0xffff:
		hdr = append(hdr, 0x80|126, byte(n>>8), byte(n))
	default:
		hdr = append(hdr, 0x80|127, byte(n>>56), byte(n>>48), byte(n>>40), byte(n>>32), byte(n>>24), byte(n>>16), byte(n>>8), byte(n))
	}
	var mask [4]byte
	if _, err := rand.Read(mask[:]); err != nil {
		return err
	}
	hdr = append(hdr, mask[:]...)
	masked := make([]byte, len(payload))
	for i, b := range payload {
		masked[i] = b ^ mask[i&3]
	}
	if _, err := c.conn.Write(hdr); err != nil {
		return err
	}
	if len(masked) > 0 {
		_, err := c.conn.Write(masked)
		return err
	}
	return nil
}
func (c *t3WSConn) ReadMessage() (byte, []byte, error) {
	var msgOp byte
	var out []byte
	for {
		var h [2]byte
		if _, err := io.ReadFull(c.br, h[:]); err != nil {
			return 0, nil, err
		}
		fin, op, masked, n := h[0]&0x80 != 0, h[0]&0x0f, h[1]&0x80 != 0, uint64(h[1]&0x7f)
		ext := 0
		if n == 126 {
			ext = 2
		} else if n == 127 {
			ext = 8
		}
		if ext > 0 {
			var b [8]byte
			if _, err := io.ReadFull(c.br, b[:ext]); err != nil {
				return 0, nil, err
			}
			n = 0
			for _, x := range b[:ext] {
				n = n<<8 | uint64(x)
			}
		}
		if n > t3WSMaxFrameBytes || uint64(len(out))+n > t3WSMaxFrameBytes {
			return 0, nil, errors.New("t3 ws frame exceeds cap")
		}
		var mask [4]byte
		if masked {
			if _, err := io.ReadFull(c.br, mask[:]); err != nil {
				return 0, nil, err
			}
		}
		buf := make([]byte, n)
		if _, err := io.ReadFull(c.br, buf); err != nil {
			return 0, nil, err
		}
		if masked {
			for i := range buf {
				buf[i] ^= mask[i&3]
			}
		}
		switch op {
		case 0x9, 0xA:
			return op, buf, nil
		case 0x8:
			return 0x8, buf, io.EOF
		case 0x0:
			if msgOp == 0 {
				return 0, nil, errors.New("unexpected ws continuation")
			}
			out = append(out, buf...)
		default:
			msgOp, out = op, append(out[:0], buf...)
		}
		if fin {
			return msgOp, out, nil
		}
	}
}

type t3RPCFrame struct {
	Tag       string            `json:"_tag"`
	RequestID json.RawMessage   `json:"requestId"`
	Values    []json.RawMessage `json:"values"`
	Exit      *struct {
		Tag   string          `json:"_tag"`
		Value json.RawMessage `json:"value"`
		Cause json.RawMessage `json:"cause"`
	} `json:"exit"`
}

func normalizeReqID(raw json.RawMessage) string {
	s := strings.TrimSpace(string(raw))
	s = strings.Trim(s, `"`)
	return s
}
func (c *t3WSClient) applyShellChunks(values []json.RawMessage, markReady func()) {
	changed := false
	for _, raw := range values {
		var env struct {
			Kind              string          `json:"kind"`
			Location          string          `json:"location"`
			ThreadID          string          `json:"threadId"`
			ProjectID         string          `json:"projectId"`
			Sequence          uint64          `json:"sequence"`
			SnapshotSequence  uint64          `json:"snapshotSequence"`
			ThroughSequence   *uint64         `json:"throughSequence"`
			ResolvedRepoRoots json.RawMessage `json:"resolvedRepositoryIdentityRoots"`
			Project           *t3ProjectEntry `json:"project"`
			Snapshot          *struct {
				SnapshotSequence *uint64             `json:"snapshotSequence"`
				Threads          []t3ShellThreadWire `json:"threads"`
				ArchivedThreads  []t3ShellThreadWire `json:"archivedThreads"`
				Projects         []t3ProjectEntry    `json:"projects"`
			} `json:"snapshot"`
			Thread *t3ShellThreadWire         `json:"thread"`
			Patch  map[string]json.RawMessage `json:"patch"`
			Event  *struct {
				Type    string          `json:"type"`
				Payload json.RawMessage `json:"payload"`
			} `json:"event"`
		}
		if json.Unmarshal(raw, &env) != nil {
			continue
		}
		if env.Kind == "snapshot-required" {
			c.flagShellResync()
			continue
		}
		snapSeq := env.SnapshotSequence
		if env.Snapshot != nil && env.Snapshot.SnapshotSequence != nil {
			snapSeq = *env.Snapshot.SnapshotSequence
		}
		seq := env.Sequence
		if env.Kind == "synchronized" && env.ThroughSequence != nil {
			seq = *env.ThroughSequence
		}
		if env.Kind != "snapshot" && seq > 0 {
			c.mu.Lock()
			if c.shellSeqKnown && seq < c.shellSeq {
				c.shellNeedsFull, c.shellResyncFlag = true, true
				c.mu.Unlock()
				continue
			}
			c.shellSeq, c.shellSeqKnown = max(c.shellSeq, seq), true
			c.mu.Unlock()
		}
		threadID := env.ThreadID
		if threadID == "" && env.Thread != nil {
			threadID = env.Thread.ID
		}
		switch env.Kind {
		case "snapshot":
			if env.Snapshot == nil {
				continue
			}
			c.mu.Lock()
			for _, p := range env.Snapshot.Projects {
				if p.ID != "" {
					c.shellProjects[p.ID] = p
				}
			}
			if len(env.Snapshot.Threads)+len(env.Snapshot.ArchivedThreads) == 0 && len(c.threads) > 0 {
				c.shellNeedsFull = false
				c.mu.Unlock()
				markReady()
				continue
			}
			next, nextRuns := map[string]t3ThreadEntry{}, map[string]string{}
			add := func(wires []t3ShellThreadWire, archived bool) {
				for _, tw := range wires {
					if tw.ID == "" {
						continue
					}
					ent := tw.toEntry()
					ent.Archived = ent.Archived || archived
					next[tw.ID] = ent
					if ent.ActiveRunID != "" {
						nextRuns[tw.ID] = ent.ActiveRunID
					}
				}
			}
			add(env.Snapshot.Threads, false)
			add(env.Snapshot.ArchivedThreads, true)
			c.threads, c.activeRuns, c.shellNeedsFull = next, nextRuns, false
			if snapSeq > 0 {
				c.shellSeq, c.shellSeqKnown = snapSeq, true
			}
			c.mu.Unlock()
			markReady()
			changed = true
		case "synchronized":
			c.mu.Lock()
			c.shellNeedsFull = false
			c.mu.Unlock()
			markReady()
		case "project.updated":
			if env.Project != nil && env.Project.ID != "" {
				c.mu.Lock()
				c.shellProjects[env.Project.ID] = *env.Project
				c.mu.Unlock()
			}
		case "project.removed":
			c.mu.Lock()
			delete(c.shellProjects, env.ProjectID)
			c.mu.Unlock()
		case "threadUpserted", "thread.updated":
			if env.Thread == nil || env.Thread.ID == "" {
				continue
			}
			ent := env.Thread.toEntry()
			ent.Archived = ent.Archived || env.Location == "archive"
			c.mu.Lock()
			c.threads[ent.ThreadID] = ent
			if ent.ActiveRunID != "" {
				c.activeRuns[ent.ThreadID] = ent.ActiveRunID
			} else {
				delete(c.activeRuns, ent.ThreadID)
			}
			c.mu.Unlock()
			changed = true
		case "thread.patched":
			if threadID == "" || len(env.Patch) == 0 {
				continue
			}
			c.mu.Lock()
			cur := c.threads[threadID]
			if cur.ThreadID == "" {
				cur = t3ThreadEntry{ThreadID: threadID}
			}
			applyT3ThreadPatch(&cur, env.Patch, env.Location)
			c.threads[threadID] = cur
			if cur.ActiveRunID != "" {
				c.activeRuns[threadID] = cur.ActiveRunID
			} else if _, ok := env.Patch["activeRunId"]; ok {
				delete(c.activeRuns, threadID)
			}
			c.mu.Unlock()
			changed = true
		case "threadRemoved", "thread.removed":
			c.mu.Lock()
			delete(c.threads, threadID)
			delete(c.activeRuns, threadID)
			c.mu.Unlock()
			changed = changed || threadID != ""
		default:
			if env.Event != nil && len(env.Event.Payload) > 0 && c.applyShellEvent(env.Event.Type, env.Event.Payload) {
				changed = true
			}
		}
	}
	if changed && c.backend != nil {
		c.backend.notifyInventoryChange()
	}
}
func (c *t3WSClient) flagShellResync() {
	c.mu.Lock()
	c.shellNeedsFull, c.shellResyncFlag = true, true
	c.mu.Unlock()
}
func jsonRawIsNull(raw json.RawMessage) bool {
	t := bytes.TrimSpace(raw)
	return len(t) == 0 || bytes.Equal(t, []byte("null"))
}
func patchStr(patch map[string]json.RawMessage, key string, dst *string, clearOnNull bool) {
	raw, ok := patch[key]
	if !ok {
		return
	}
	if jsonRawIsNull(raw) {
		if clearOnNull {
			*dst = ""
		}
		return
	}
	var v string
	if json.Unmarshal(raw, &v) == nil {
		*dst = v
	}
}
func t3PatchVal[T any](patch map[string]json.RawMessage, key string, fn func(T)) {
	if raw, ok := patch[key]; ok && !jsonRawIsNull(raw) {
		var v T
		if json.Unmarshal(raw, &v) == nil {
			fn(v)
		}
	}
}
func applyT3ThreadPatch(cur *t3ThreadEntry, patch map[string]json.RawMessage, location string) {
	cur.Archived = cur.Archived || location == "archive"
	for _, f := range []struct {
		key      string
		dst      *string
		nilClear bool
	}{{"title", &cur.Title, false}, {"projectId", &cur.ProjectID, false}, {"status", &cur.Status, false}, {"providerInstanceId", &cur.ProviderInstanceID, false}, {"runtimeMode", &cur.RuntimeMode, true}, {"interactionMode", &cur.InteractionMode, true}, {"branch", &cur.Branch, true}, {"worktreePath", &cur.WorktreePath, true}, {"activeRunId", &cur.ActiveRunID, true}, {"activityRunStartedAt", &cur.ActiveRunStartedAt, true}, {"activityRunStatus", &cur.ActivityRunStatus, true}, {"lastError", &cur.LastError, true}, {"updatedAt", &cur.UpdatedAt, false}} {
		patchStr(patch, f.key, f.dst, f.nilClear)
	}
	if cur.ActiveRunStartedAt == "" && cur.ActiveRunID != "" {
		patchStr(patch, "latestRunStartedAt", &cur.ActiveRunStartedAt, false)
	}
	if _, ok := patch["runningSubagentCount"]; ok {
		cur.RunningSubagentCount = 0
		t3PatchVal(patch, "runningSubagentCount", func(v int) { cur.RunningSubagentCount = max(0, v) })
	}
	if _, ok := patch["pendingBackgroundTasks"]; ok {
		cur.AwaitedBackgroundTasks, cur.BackgroundTaskSummary = 0, ""
		t3PatchVal(patch, "pendingBackgroundTasks", func(v []t3BackgroundTaskWire) {
			cur.AwaitedBackgroundTasks, cur.BackgroundTaskSummary = summarizeBackgroundTasks(v)
		})
	}
	if _, ok := patch["blockedOnThreadWait"]; ok {
		cur.BlockedOnThreadWait = false
		t3PatchVal(patch, "blockedOnThreadWait", func(v bool) { cur.BlockedOnThreadWait = v })
	}
	if _, ok := patch["latestVisibleMessage"]; ok {
		cur.LatestVisiblePreview = ""
		t3PatchVal(patch, "latestVisibleMessage", func(v t3VisibleMessageWire) { cur.LatestVisiblePreview = t3Scrub(v.Text, 120) })
	}
	if _, ok := patch["modelSelection"]; ok {
		cur.Model = ""
		t3PatchVal(patch, "modelSelection", func(v t3ModelSelWire) {
			if v.InstanceID != "" {
				cur.ProviderInstanceID = v.InstanceID
			}
			cur.Model = v.Model
		})
	}
	if raw, ok := patch["pendingRuntimeRequest"]; ok {
		cur.WaitingForInput = !jsonRawIsNull(raw)
		cur.PendingRequestKind = extractT3PendingRequestKind(raw)
	}
	t3PatchVal(patch, "itemCount", func(v int) { cur.ItemCount = v })
	if _, ok := patch["settledAt"]; ok {
		cur.Settled = false
		t3PatchVal(patch, "settledAt", func(v string) { cur.Settled = v != "" })
	}
	if raw, ok := patch["archivedAt"]; ok {
		if jsonRawIsNull(raw) {
			cur.Archived = cur.Archived && location == "archive"
		} else {
			t3PatchVal(patch, "archivedAt", func(v string) {
				if v != "" {
					cur.Archived = true
				}
			})
		}
	}
	if _, ok := patch["deletedAt"]; ok {
		t3PatchVal(patch, "deletedAt", func(v string) {
			if v != "" {
				cur.Archived = true
			}
		})
	}
	if _, has := patch["status"]; !has {
		for _, k := range []string{"activeRunId", "activityRunStatus", "runningSubagentCount", "pendingBackgroundTasks", "blockedOnThreadWait", "pendingRuntimeRequest"} {
			if _, ok := patch[k]; ok {
				cur.Status = ""
				break
			}
		}
	}
	normalizeT3EntryStatus(cur)
}
func isT3SubItemEvent(eventType string) bool {
	lo := strings.ToLower(eventType)
	for _, tok := range []string{"item", "tool", "message", "plan", "checkpoint", "subagent", "delta", "reasoning", "notification", "task"} {
		if strings.Contains(lo, tok) && lo != "message.dispatched" {
			return true
		}
	}
	return false
}
func (c *t3WSClient) applyShellEvent(eventType string, payload json.RawMessage) bool {
	var e struct {
		ThreadID             string `json:"threadId"`
		RunID, Title, Status string
	}
	if json.Unmarshal(payload, &e) != nil || e.ThreadID == "" {
		return false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	cur, ok := c.threads[e.ThreadID]
	if !ok {
		cur = t3ThreadEntry{ThreadID: e.ThreadID, Title: e.Title}
	}
	prev := cur
	lo := strings.ToLower(eventType)
	subItem := isT3SubItemEvent(lo)
	switch {
	case strings.Contains(lo, "archived"), strings.Contains(lo, "deleted"):
		cur.Archived = true
	case strings.Contains(lo, "unsettled"):
		cur.Settled = false
	case strings.Contains(lo, "settled"):
		cur.Settled = true
	case lo == "run.started" || lo == "run.running" || lo == "message.dispatched" || (!subItem && (strings.Contains(lo, "started") || strings.Contains(lo, "dispatched"))):
		cur.Status, cur.ActivityRunStatus, cur.Settled = "running", "running", false
		if e.RunID != "" {
			cur.ActiveRunID = e.RunID
			c.activeRuns[e.ThreadID] = e.RunID
		}
	case lo == "run.failed":
		if e.RunID == "" || cur.ActiveRunID == "" || cur.ActiveRunID == e.RunID {
			cur.ActiveRunID, cur.ActivityRunStatus = "", ""
			delete(c.activeRuns, e.ThreadID)
		}
		cur.WaitingForInput, cur.PendingRequestKind, cur.Status = false, "", "failed"
		normalizeT3EntryStatus(&cur)
	case lo == "run.completed" || lo == "run.stopped" || lo == "run.interrupted" || lo == "run.cancelled" || lo == "thread.stopped":
		if e.RunID == "" || cur.ActiveRunID == "" || cur.ActiveRunID == e.RunID {
			cur.ActiveRunID, cur.ActivityRunStatus = "", ""
			delete(c.activeRuns, e.ThreadID)
		}
		cur.WaitingForInput, cur.PendingRequestKind, cur.Status = false, "", "idle"
		normalizeT3EntryStatus(&cur)
	case strings.Contains(lo, "runtime-request") && strings.Contains(lo, "responded"):
		cur.WaitingForInput, cur.PendingRequestKind = false, ""
		normalizeT3EntryStatus(&cur)
	case strings.Contains(lo, "runtime-request"):
		cur.WaitingForInput, cur.Status = true, "waiting"
		if kind := extractT3PendingRequestKind(payload); kind != "" {
			cur.PendingRequestKind = kind
		}
	}
	if e.Title != "" && !subItem {
		cur.Title = e.Title
	}
	if e.Status != "" && !subItem {
		cur.Status = e.Status
		normalizeT3EntryStatus(&cur)
	}
	cur.UpdatedAt = time.Now().UTC().Format(time.RFC3339Nano)
	c.threads[e.ThreadID] = cur
	return cur.Status != prev.Status || cur.WaitingForInput != prev.WaitingForInput || cur.Archived != prev.Archived || cur.Settled != prev.Settled || cur.ActiveRunID != prev.ActiveRunID || cur.Title != prev.Title
}
func (c *t3WSClient) call(ctx context.Context, tag string, payload any) (json.RawMessage, error) {
	conn, _, err := c.ensureConnected(ctx)
	if err != nil {
		return nil, err
	}
	reqID := strconv.FormatUint(c.reqSeq.Add(1), 10)
	p := t3PendingRPC{ch: make(chan t3RPCFrame, 1), gen: conn.gen}
	c.pendingMu.Lock()
	c.pending[reqID] = p
	c.pendingMu.Unlock()
	defer func() {
		c.pendingMu.Lock()
		delete(c.pending, reqID)
		c.pendingMu.Unlock()
	}()
	raw, err := json.Marshal(map[string]any{"_tag": "Request", "id": reqID, "tag": tag, "payload": payload, "headers": []any{}})
	if err != nil {
		return nil, err
	}
	c.mu.Lock()
	tok := c.token
	c.mu.Unlock()
	var werr error
	if conn.writer != nil {
		werr = conn.writer.EnqueueRequest(ctx, raw)
	} else {
		werr = conn.WriteText(raw)
	}
	if werr != nil {
		conn.Close()
		c.failPendingForGen(conn.gen)
		return nil, sanitizeT3Error(werr, tok)
	}
	callCtx, cancel := context.WithTimeout(ctx, t3WSRPCTimeout)
	defer cancel()
	select {
	case <-callCtx.Done():
		return nil, callCtx.Err()
	case frame, ok := <-p.ch:
		if !ok {
			return nil, errors.New("t3 ws connection closed")
		}
		if frame.Exit == nil {
			return nil, errors.New("t3 ws missing exit payload")
		}
		if frame.Exit.Tag != "Success" {
			msg := redactT3Token(agentobs.TruncateUTF8(agentobs.RedactString(string(frame.Exit.Cause)), 200), tok)
			return nil, fmt.Errorf("t3 rpc %s failed: %s", tag, msg)
		}
		return frame.Exit.Value, nil
	}
}
func (c *t3WSClient) resolveThreadCwdLocked(th *t3ThreadEntry) {
	if th.WorktreePath == "" && th.ProjectID != "" {
		if proj, ok := c.shellProjects[th.ProjectID]; ok && proj.WorkspaceRoot != "" {
			th.WorktreePath = proj.WorkspaceRoot
		}
	}
}
func (c *t3WSClient) ListThreads(ctx context.Context) ([]t3ThreadEntry, error) {
	_, ready, err := c.ensureConnected(ctx)
	if err != nil {
		return nil, err
	}
	if ready != nil {
		waitCtx, cancel := context.WithTimeout(ctx, 4*time.Second)
		defer cancel()
		select {
		case <-ready:
		case <-waitCtx.Done():
			return nil, waitCtx.Err()
		}
	}
	c.mu.Lock()
	out := make([]t3ThreadEntry, 0, len(c.threads))
	for _, th := range c.threads {
		c.resolveThreadCwdLocked(&th)
		out = append(out, th)
	}
	c.mu.Unlock()
	sortT3Threads(out)
	return out, nil
}
func sortT3Threads(threads []t3ThreadEntry) {
	rank := func(th t3ThreadEntry) int {
		if th.WaitingForInput || th.Status == "waiting" {
			return 0
		}
		if th.Status == "running" {
			return 1
		}
		return 2
	}
	sort.Slice(threads, func(i, j int) bool {
		ri, rj := rank(threads[i]), rank(threads[j])
		if ri != rj {
			return ri < rj
		}
		if threads[i].UpdatedAt != threads[j].UpdatedAt {
			return threads[i].UpdatedAt > threads[j].UpdatedAt
		}
		return threads[i].ThreadID < threads[j].ThreadID
	})
}
func t3RandomID(prefix string) string {
	var b [12]byte
	_, _ = rand.Read(b[:])
	return prefix + hex.EncodeToString(b[:])
}
func (c *t3WSClient) SendMessage(ctx context.Context, threadID, text string) error {
	cmd := map[string]any{"type": "message.dispatch", "commandId": t3RandomID("cmd:spawn:"), "threadId": threadID, "messageId": t3RandomID("msg:spawn:"), "text": text, "attachments": []any{}, "createdBy": "user", "creationSource": "web", "dispatchMode": map[string]any{"type": "start_immediately"}}
	_, err := c.call(ctx, "orchestration.dispatchCommand", cmd)
	return err
}
func (c *t3WSClient) lookupActiveRunID(ctx context.Context, threadID string) string {
	if id := c.knownActiveRunID(threadID); id != "" {
		return id
	}
	raw, err := c.call(ctx, "orchestration.getThreadProjection", map[string]any{
		"threadId": threadID,
		"fields":   []string{"runs"},
	})
	if err != nil {
		return ""
	}
	var proj struct {
		Runs []struct {
			ID     string `json:"id"`
			Status string `json:"status"`
		} `json:"runs"`
	}
	if json.Unmarshal(raw, &proj) != nil {
		return ""
	}
	var active string
	for _, r := range proj.Runs {
		if isActiveT3RunStatus(r.Status) && r.ID != "" {
			active = r.ID
		}
	}
	if active != "" {
		c.mu.Lock()
		c.activeRuns[threadID] = active
		c.mu.Unlock()
	}
	return active
}
func (c *t3WSClient) StopThread(ctx context.Context, threadID string) error {
	return c.StopThreadWithOptions(ctx, threadID, false)
}
func (c *t3WSClient) StopThreadWithOptions(ctx context.Context, threadID string, force bool) error {
	if force {
		payload := map[string]any{"threadId": threadID}
		if runID := c.lookupActiveRunID(ctx, threadID); runID != "" {
			payload["runId"] = runID
		}
		_, err := c.call(ctx, "orchestration.forceStopThread", payload)
		return err
	}
	cmd := map[string]any{"type": "thread.stop", "commandId": t3RandomID("cmd:spawn:"), "threadId": threadID, "reason": "Stopped from Spawn"}
	_, stopErr := c.call(ctx, "orchestration.dispatchCommand", cmd)
	if stopErr == nil {
		return nil
	}
	if runID := c.lookupActiveRunID(ctx, threadID); runID != "" {
		intCmd := map[string]any{"type": "run.interrupt", "commandId": t3RandomID("cmd:spawn:"), "threadId": threadID, "runId": runID, "reason": "Stopped from Spawn"}
		if _, err := c.call(ctx, "orchestration.dispatchCommand", intCmd); err == nil {
			return nil
		}
	}
	return stopErr
}
func (c *t3WSClient) RespondRuntimeRequest(ctx context.Context, threadID, requestID, decision, feedback string, answers map[string]proto.RespondAnswerValue) (string, error) {
	if decision == "dismiss" && len(answers) == 0 {
		cmd := map[string]any{"type": "thread.user-input.dismiss", "commandId": t3RandomID("cmd:spawn:"), "threadId": threadID, "requestId": requestID}
		if _, err := c.call(ctx, "orchestration.dispatchCommand", cmd); err != nil {
			return "", err
		}
		return "dismissed", nil
	}
	cmd := map[string]any{"type": "runtime-request.respond", "commandId": t3RandomID("cmd:spawn:"), "threadId": threadID, "requestId": requestID}
	if decision != "" {
		cmd["decision"] = decision
	}
	if feedback != "" {
		cmd["feedback"] = feedback
	}
	if len(answers) > 0 {
		wireAnswers := make(map[string]any, len(answers))
		for k, v := range answers {
			wireAnswers[k] = v.WireValue()
		}
		cmd["answers"] = wireAnswers
	}
	if _, err := c.call(ctx, "orchestration.dispatchCommand", cmd); err != nil {
		return "", err
	}
	return "responded", nil
}
func (b *ObserveBackend) t3WSClientFor(home, bin string) *t3WSClient {
	b.t3WSMu.Lock()
	defer b.t3WSMu.Unlock()
	if b.t3Clients == nil {
		b.t3Clients = map[string]*t3WSClient{}
	}
	if c, ok := b.t3Clients[home]; ok {
		return c
	}
	c := newT3WSClient(b, home, bin)
	b.t3Clients[home] = c
	return c
}
