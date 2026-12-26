package agentexec

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/thinkseek/spawn-node/agentobs"
)

const (
	t3WSProtocolVersion  = "2"
	t3WSMaxFrameBytes    = 32 << 20 // 32 MiB bounded shell snapshot cap
	t3WSConnectTimeout   = 5 * time.Second
	t3WSRPCTimeout       = 10 * time.Second
	t3WSReconnectBackoff = 2 * time.Second
)

type t3ServerRuntime struct {
	Version       int    `json:"version"`
	PID           int    `json:"pid"`
	Port          int    `json:"port"`
	Origin        string `json:"origin"`
	ServerVersion string `json:"serverVersion"`
}

func readT3ServerRuntime(t3Home string) (t3ServerRuntime, bool) {
	if !filepath.IsAbs(t3Home) {
		return t3ServerRuntime{}, false
	}
	raw, err := os.ReadFile(filepath.Join(t3Home, "userdata", "server-runtime.json"))
	if err != nil {
		return t3ServerRuntime{}, false
	}
	var rt t3ServerRuntime
	if json.Unmarshal(raw, &rt) != nil || rt.Port <= 0 || rt.Port > 65535 {
		return t3ServerRuntime{}, false
	}
	if rt.PID > 0 && !t3ProcessAlive(rt.PID) {
		return t3ServerRuntime{}, false
	}
	return rt, true
}

func t3ProcessAlive(pid int) bool {
	if pid <= 0 {
		return false
	}
	err := syscall.Kill(pid, 0)
	return err == nil || errors.Is(err, syscall.EPERM)
}

func t3WSAddrForRuntime(rt t3ServerRuntime) (string, error) {
	if rt.Origin != "" {
		u, err := url.Parse(rt.Origin)
		if err == nil && u.Host != "" {
			host := u.Hostname()
			if host == "127.0.0.1" || host == "localhost" || host == "::1" {
				return u.Host, nil
			}
			return "", fmt.Errorf("refusing non-loopback T3 server origin %q", host)
		}
	}
	return net.JoinHostPort("127.0.0.1", strconv.Itoa(rt.Port)), nil
}

type t3WSConn struct {
	conn    net.Conn
	br      *bufio.Reader
	writeMu sync.Mutex
	closed  bool
}

func dialT3WS(ctx context.Context, hostPort, bearerToken string) (*t3WSConn, error) {
	d := net.Dialer{Timeout: t3WSConnectTimeout}
	conn, err := d.DialContext(ctx, "tcp", hostPort)
	if err != nil {
		return nil, err
	}
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		_ = conn.Close()
		return nil, err
	}
	secKey := base64.StdEncoding.EncodeToString(nonce[:])
	var req bytes.Buffer
	fmt.Fprintf(&req, "GET /ws?orchestrationProtocol=%s HTTP/1.1\r\nHost: %s\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: %s\r\nSec-WebSocket-Version: 13\r\nAuthorization: Bearer %s\r\n\r\n",
		t3WSProtocolVersion, hostPort, secKey, bearerToken)
	_ = conn.SetDeadline(time.Now().Add(t3WSConnectTimeout))
	if _, err := conn.Write(req.Bytes()); err != nil {
		_ = conn.Close()
		return nil, err
	}
	br := bufio.NewReaderSize(conn, 64*1024)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodGet})
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	if resp.StatusCode != http.StatusSwitchingProtocols {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		_ = resp.Body.Close()
		_ = conn.Close()
		return nil, fmt.Errorf("t3 ws upgrade failed: HTTP %d", resp.StatusCode)
	}
	_ = conn.SetDeadline(time.Time{})
	return &t3WSConn{conn: conn, br: br}, nil
}

func (c *t3WSConn) Close() {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	if c.closed {
		return
	}
	c.closed = true
	_ = c.writeFrameLocked(0x8, []byte{0x03, 0xe8})
	_ = c.conn.Close()
}

func (c *t3WSConn) WriteText(payload []byte) error {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	if c.closed {
		return net.ErrClosed
	}
	return c.writeFrameLocked(0x1, payload)
}

func (c *t3WSConn) WritePong(payload []byte) error {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	if c.closed {
		return net.ErrClosed
	}
	return c.writeFrameLocked(0xA, payload)
}

func (c *t3WSConn) writeFrameLocked(op byte, payload []byte) error {
	var hdr [14]byte
	hdr[0] = 0x80 | (op & 0x0f)
	idx := 2
	switch n := len(payload); {
	case n < 126:
		hdr[1] = 0x80 | byte(n)
	case n <= 0xffff:
		hdr[1] = 0x80 | 126
		binary.BigEndian.PutUint16(hdr[2:4], uint16(n))
		idx = 4
	default:
		hdr[1] = 0x80 | 127
		binary.BigEndian.PutUint64(hdr[2:10], uint64(n))
		idx = 10
	}
	var mask [4]byte
	if _, err := rand.Read(mask[:]); err != nil {
		return err
	}
	copy(hdr[idx:idx+4], mask[:])
	masked := make([]byte, len(payload))
	for i, b := range payload {
		masked[i] = b ^ mask[i&3]
	}
	if _, err := c.conn.Write(hdr[:idx+4]); err != nil {
		return err
	}
	if len(masked) > 0 {
		if _, err := c.conn.Write(masked); err != nil {
			return err
		}
	}
	return nil
}

func (c *t3WSConn) ReadMessage() (byte, []byte, error) {
	var msgOp byte
	var out bytes.Buffer
	for {
		var h [2]byte
		if _, err := io.ReadFull(c.br, h[:]); err != nil {
			return 0, nil, err
		}
		fin := h[0]&0x80 != 0
		op := h[0] & 0x0f
		masked := h[1]&0x80 != 0
		n := uint64(h[1] & 0x7f)
		switch n {
		case 126:
			var ext [2]byte
			if _, err := io.ReadFull(c.br, ext[:]); err != nil {
				return 0, nil, err
			}
			n = uint64(binary.BigEndian.Uint16(ext[:]))
		case 127:
			var ext [8]byte
			if _, err := io.ReadFull(c.br, ext[:]); err != nil {
				return 0, nil, err
			}
			n = binary.BigEndian.Uint64(ext[:])
		}
		if n > t3WSMaxFrameBytes || uint64(out.Len())+n > t3WSMaxFrameBytes {
			return 0, nil, errors.New("t3 ws frame exceeds cap")
		}
		var mask [4]byte
		if masked {
			if _, err := io.ReadFull(c.br, mask[:]); err != nil {
				return 0, nil, err
			}
		}
		buf := make([]byte, n)
		if n > 0 {
			if _, err := io.ReadFull(c.br, buf); err != nil {
				return 0, nil, err
			}
			if masked {
				for i := range buf {
					buf[i] ^= mask[i&3]
				}
			}
		}
		switch op {
		case 0x9: // ping
			_ = c.WritePong(buf)
			continue
		case 0xA: // pong
			continue
		case 0x8: // close
			return 0x8, buf, io.EOF
		case 0x0: // continuation
			if msgOp == 0 {
				return 0, nil, errors.New("unexpected ws continuation")
			}
			out.Write(buf)
		default:
			msgOp = op
			out.Write(buf)
		}
		if fin {
			return msgOp, out.Bytes(), nil
		}
	}
}

type t3ShellThreadWire struct {
	ID                    string          `json:"id"`
	ProjectID             string          `json:"projectId"`
	Title                 string          `json:"title"`
	Status                string          `json:"status"`
	ProviderInstanceID    string          `json:"providerInstanceId"`
	ModelSelection        *t3ModelSelWire `json:"modelSelection"`
	RuntimeMode           string          `json:"runtimeMode"`
	InteractionMode       string          `json:"interactionMode"`
	Branch                *string         `json:"branch"`
	WorktreePath          *string         `json:"worktreePath"`
	ActiveRunID           *string         `json:"activeRunId"`
	ActivityRunStartedAt  *string         `json:"activityRunStartedAt"`
	LatestRunStartedAt    *string         `json:"latestRunStartedAt"`
	SettledAt             *string         `json:"settledAt"`
	ArchivedAt            *string         `json:"archivedAt"`
	DeletedAt             *string         `json:"deletedAt"`
	ItemCount             int             `json:"itemCount"`
	UpdatedAt             string          `json:"updatedAt"`
	LastError             *string         `json:"lastError"`
	PendingRuntimeRequest json.RawMessage `json:"pendingRuntimeRequest"`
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

func (w t3ShellThreadWire) toEntry() t3ThreadEntry {
	prov := w.ProviderInstanceID
	model := ""
	if w.ModelSelection != nil {
		if prov == "" {
			prov = w.ModelSelection.InstanceID
		}
		model = w.ModelSelection.Model
	}
	waiting := len(bytes.TrimSpace(w.PendingRuntimeRequest)) > 0 && string(bytes.TrimSpace(w.PendingRuntimeRequest)) != "null"
	activeRunID := derefStr(w.ActiveRunID)
	activeStarted := derefStr(w.ActivityRunStartedAt)
	if activeStarted == "" && activeRunID != "" {
		activeStarted = derefStr(w.LatestRunStartedAt)
	}
	return t3ThreadEntry{
		ThreadID:           w.ID,
		Title:              w.Title,
		Status:             w.Status,
		ProviderInstanceID: prov,
		Model:              model,
		Branch:             derefStr(w.Branch),
		WorktreePath:       derefStr(w.WorktreePath),
		RuntimeMode:        w.RuntimeMode,
		InteractionMode:    w.InteractionMode,
		ActiveRunID:        activeRunID,
		ActiveRunStartedAt: activeStarted,
		LastError:          derefStr(w.LastError),
		WaitingForInput:    waiting,
		Settled:            w.SettledAt != nil && *w.SettledAt != "",
		Archived:           (w.ArchivedAt != nil && *w.ArchivedAt != "") || (w.DeletedAt != nil && *w.DeletedAt != ""),
		ItemCount:          w.ItemCount,
		UpdatedAt:          w.UpdatedAt,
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

type t3WSClient struct {
	backend *ObserveBackend
	home    string
	bin     string

	mu          sync.Mutex
	conn        *t3WSConn
	hostPort    string
	token       string
	shellReqID  string
	shellReady  chan struct{}
	threads     map[string]t3ThreadEntry
	activeRuns  map[string]string
	lastAttempt time.Time

	pendingMu sync.Mutex
	pending   map[string]chan t3RPCFrame
	reqSeq    atomic.Uint64
}

func newT3WSClient(b *ObserveBackend, home, bin string) *t3WSClient {
	return &t3WSClient{
		backend:    b,
		home:       home,
		bin:        bin,
		threads:    map[string]t3ThreadEntry{},
		activeRuns: map[string]string{},
		pending:    map[string]chan t3RPCFrame{},
	}
}

func (c *t3WSClient) issueToken(ctx context.Context) (string, error) {
	runCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	out, err := c.backend.runT3(runCtx, c.bin, []string{
		"auth", "session", "issue",
		"--base-dir", c.home,
		"--scope", "orchestration:read",
		"--scope", "orchestration:operate",
		"--ttl", "7d",
		"--label", "spawn-node",
		"--token-only",
	}, "")
	if err != nil {
		return "", err
	}
	tok := strings.TrimSpace(string(out))
	if tok == "" {
		return "", errors.New("empty bearer token from t3 auth session issue")
	}
	return tok, nil
}

func (c *t3WSClient) ensureConnected(ctx context.Context) (*t3WSConn, chan struct{}, error) {
	rt, ok := readT3ServerRuntime(c.home)
	if !ok {
		return nil, nil, errors.New("t3 server-runtime.json unavailable")
	}
	hostPort, err := t3WSAddrForRuntime(rt)
	if err != nil {
		return nil, nil, err
	}

	c.mu.Lock()
	if c.conn != nil && c.hostPort == hostPort {
		conn, ready := c.conn, c.shellReady
		c.mu.Unlock()
		return conn, ready, nil
	}
	if !c.lastAttempt.IsZero() && time.Since(c.lastAttempt) < t3WSReconnectBackoff {
		c.mu.Unlock()
		return nil, nil, errors.New("t3 ws reconnect backoff")
	}
	c.lastAttempt = time.Now()
	oldConn := c.conn
	c.conn = nil
	tok := c.token
	c.mu.Unlock()
	if oldConn != nil {
		oldConn.Close()
	}

	if tok == "" {
		tok, err = c.issueToken(ctx)
		if err != nil {
			return nil, nil, err
		}
	}
	conn, err := dialT3WS(ctx, hostPort, tok)
	if err != nil {
		// Token may have been revoked or rotated; re-issue once.
		if freshTok, tokErr := c.issueToken(ctx); tokErr == nil && freshTok != tok {
			tok = freshTok
			conn, err = dialT3WS(ctx, hostPort, tok)
		}
		if err != nil {
			c.mu.Lock()
			c.token = ""
			c.mu.Unlock()
			return nil, nil, err
		}
	}

	ready := make(chan struct{})
	shellID := strconv.FormatUint(c.reqSeq.Add(1), 10)
	c.mu.Lock()
	c.conn = conn
	c.hostPort = hostPort
	c.token = tok
	c.shellReqID = shellID
	c.shellReady = ready
	c.mu.Unlock()

	go c.readLoop(conn, shellID, ready)

	subReq, _ := json.Marshal(map[string]any{
		"_tag":    "Request",
		"id":      shellID,
		"tag":     "orchestration.subscribeShell",
		"payload": map[string]any{"omitOlderSettled": true, "omitIdleSubagents": true},
		"headers": []any{},
	})
	if err := conn.WriteText(subReq); err != nil {
		conn.Close()
		return nil, nil, err
	}
	return conn, ready, nil
}

func (c *t3WSClient) readLoop(conn *t3WSConn, shellID string, ready chan struct{}) {
	var readyOnce sync.Once
	markReady := func() { readyOnce.Do(func() { close(ready) }) }
	defer func() {
		markReady()
		conn.Close()
		c.mu.Lock()
		if c.conn == conn {
			c.conn = nil
		}
		c.mu.Unlock()
		c.failPending()
	}()
	for {
		op, payload, err := conn.ReadMessage()
		if err != nil {
			return
		}
		if op != 0x1 {
			continue
		}
		trimmed := bytes.TrimSpace(payload)
		if len(trimmed) == 0 {
			continue
		}
		var frames []t3RPCFrame
		if trimmed[0] == '[' {
			if json.Unmarshal(trimmed, &frames) != nil {
				continue
			}
		} else {
			var single t3RPCFrame
			if json.Unmarshal(trimmed, &single) != nil {
				continue
			}
			frames = []t3RPCFrame{single}
		}
		for _, f := range frames {
			reqID := normalizeReqID(f.RequestID)
			if reqID == shellID {
				if f.Tag == "Chunk" {
					c.applyShellChunks(f.Values, markReady)
					ack, _ := json.Marshal(map[string]any{"_tag": "Ack", "requestId": shellID})
					_ = conn.WriteText(ack)
				} else if f.Tag == "Exit" {
					return
				}
				continue
			}
			if f.Tag == "Exit" && reqID != "" {
				c.pendingMu.Lock()
				ch, ok := c.pending[reqID]
				if ok {
					delete(c.pending, reqID)
				}
				c.pendingMu.Unlock()
				if ok {
					ch <- f
				}
			}
		}
	}
}

func (c *t3WSClient) failPending() {
	c.pendingMu.Lock()
	defer c.pendingMu.Unlock()
	for id, ch := range c.pending {
		close(ch)
		delete(c.pending, id)
	}
}

func (c *t3WSClient) applyShellChunks(values []json.RawMessage, markReady func()) {
	for _, raw := range values {
		var env struct {
			Kind              string          `json:"kind"`
			Location          string          `json:"location"`
			ThreadID          string          `json:"threadId"`
			ResolvedRepoRoots json.RawMessage `json:"resolvedRepositoryIdentityRoots"`
			Snapshot          *struct {
				Threads []t3ShellThreadWire `json:"threads"`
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
		switch env.Kind {
		case "snapshot":
			if env.Snapshot != nil {
				// T3 Code emits a secondary snapshot frame carrying
				// resolvedRepositoryIdentityRoots with threads: [] right after
				// the full thread snapshot; never let it wipe populated threads.
				if len(env.Snapshot.Threads) == 0 && len(bytes.TrimSpace(env.ResolvedRepoRoots)) > 0 {
					markReady()
					continue
				}
				next := make(map[string]t3ThreadEntry, len(env.Snapshot.Threads))
				nextRuns := make(map[string]string)
				for _, tw := range env.Snapshot.Threads {
					if tw.ID == "" {
						continue
					}
					ent := tw.toEntry()
					next[tw.ID] = ent
					if ent.ActiveRunID != "" {
						nextRuns[tw.ID] = ent.ActiveRunID
					}
				}
				c.mu.Lock()
				c.threads = next
				c.activeRuns = nextRuns
				c.mu.Unlock()
				markReady()
			}
		case "synchronized":
			markReady()
		case "threadUpserted", "thread.updated":
			if env.Thread != nil && env.Thread.ID != "" {
				ent := env.Thread.toEntry()
				if env.Location == "archive" {
					ent.Archived = true
				}
				c.mu.Lock()
				c.threads[ent.ThreadID] = ent
				if ent.ActiveRunID != "" {
					c.activeRuns[ent.ThreadID] = ent.ActiveRunID
				} else {
					delete(c.activeRuns, ent.ThreadID)
				}
				c.mu.Unlock()
			}
		case "thread.patched":
			id := env.ThreadID
			if id == "" && env.Thread != nil {
				id = env.Thread.ID
			}
			if id != "" && len(env.Patch) > 0 {
				c.mu.Lock()
				cur, ok := c.threads[id]
				if !ok {
					cur = t3ThreadEntry{ThreadID: id}
				}
				applyT3ThreadPatch(&cur, env.Patch, env.Location)
				c.threads[id] = cur
				if cur.ActiveRunID != "" {
					c.activeRuns[id] = cur.ActiveRunID
				} else if _, hasKey := env.Patch["activeRunId"]; hasKey {
					delete(c.activeRuns, id)
				}
				c.mu.Unlock()
			}
		case "threadRemoved", "thread.removed":
			id := env.ThreadID
			if id == "" && env.Thread != nil {
				id = env.Thread.ID
			}
			if id != "" {
				c.mu.Lock()
				delete(c.threads, id)
				delete(c.activeRuns, id)
				c.mu.Unlock()
			}
		default:
			if env.Event != nil && len(env.Event.Payload) > 0 {
				c.applyShellEvent(env.Event.Type, env.Event.Payload)
			}
		}
	}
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

func applyT3ThreadPatch(cur *t3ThreadEntry, patch map[string]json.RawMessage, location string) {
	if location == "archive" {
		cur.Archived = true
	}
	patchStr(patch, "title", &cur.Title, false)
	patchStr(patch, "status", &cur.Status, false)
	patchStr(patch, "providerInstanceId", &cur.ProviderInstanceID, false)
	patchStr(patch, "runtimeMode", &cur.RuntimeMode, true)
	patchStr(patch, "interactionMode", &cur.InteractionMode, true)
	patchStr(patch, "branch", &cur.Branch, true)
	patchStr(patch, "worktreePath", &cur.WorktreePath, true)
	patchStr(patch, "activeRunId", &cur.ActiveRunID, true)
	patchStr(patch, "activityRunStartedAt", &cur.ActiveRunStartedAt, true)
	patchStr(patch, "lastError", &cur.LastError, true)
	patchStr(patch, "updatedAt", &cur.UpdatedAt, false)
	if cur.ActiveRunStartedAt == "" && cur.ActiveRunID != "" {
		patchStr(patch, "latestRunStartedAt", &cur.ActiveRunStartedAt, false)
	}
	if raw, ok := patch["modelSelection"]; ok {
		if jsonRawIsNull(raw) {
			cur.Model = ""
		} else {
			var ms t3ModelSelWire
			if json.Unmarshal(raw, &ms) == nil {
				if ms.InstanceID != "" {
					cur.ProviderInstanceID = ms.InstanceID
				}
				cur.Model = ms.Model
			}
		}
	}
	if raw, ok := patch["pendingRuntimeRequest"]; ok {
		cur.WaitingForInput = !jsonRawIsNull(raw)
	}
	if raw, ok := patch["itemCount"]; ok && !jsonRawIsNull(raw) {
		var v int
		if json.Unmarshal(raw, &v) == nil {
			cur.ItemCount = v
		}
	}
	if raw, ok := patch["settledAt"]; ok {
		var v string
		cur.Settled = !jsonRawIsNull(raw) && json.Unmarshal(raw, &v) == nil && v != ""
	}
	if raw, ok := patch["archivedAt"]; ok {
		var v string
		if jsonRawIsNull(raw) {
			if location != "archive" {
				cur.Archived = false
			}
		} else if json.Unmarshal(raw, &v) == nil && v != "" {
			cur.Archived = true
		}
	}
	if raw, ok := patch["deletedAt"]; ok && !jsonRawIsNull(raw) {
		var v string
		if json.Unmarshal(raw, &v) == nil && v != "" {
			cur.Archived = true
		}
	}
}

func (c *t3WSClient) applyShellEvent(eventType string, payload json.RawMessage) {
	var p struct {
		ThreadID string `json:"threadId"`
		Title    string `json:"title"`
		Status   string `json:"status"`
	}
	if json.Unmarshal(payload, &p) != nil || p.ThreadID == "" {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	cur, ok := c.threads[p.ThreadID]
	if !ok {
		cur = t3ThreadEntry{ThreadID: p.ThreadID, Title: p.Title}
	}
	switch {
	case strings.Contains(eventType, "archived"), strings.Contains(eventType, "deleted"):
		cur.Archived = true
	case strings.Contains(eventType, "settled") && !strings.Contains(eventType, "unsettled"):
		cur.Settled = true
	case strings.Contains(eventType, "unsettled"):
		cur.Settled = false
	case strings.Contains(eventType, "started"), strings.Contains(eventType, "dispatched"):
		cur.Status = "running"
		cur.Settled = false
	case strings.Contains(eventType, "completed"), strings.Contains(eventType, "stopped"), strings.Contains(eventType, "interrupted"):
		cur.Status = "idle"
		cur.WaitingForInput = false
	case strings.Contains(eventType, "runtime-request") && !strings.Contains(eventType, "responded"):
		cur.WaitingForInput = true
		cur.Status = "waiting"
	case strings.Contains(eventType, "runtime-request") && strings.Contains(eventType, "responded"):
		cur.WaitingForInput = false
	}
	if p.Title != "" {
		cur.Title = p.Title
	}
	if p.Status != "" {
		cur.Status = p.Status
	}
	cur.UpdatedAt = time.Now().UTC().Format(time.RFC3339Nano)
	c.threads[p.ThreadID] = cur
}

func (c *t3WSClient) call(ctx context.Context, tag string, payload any) (json.RawMessage, error) {
	conn, _, err := c.ensureConnected(ctx)
	if err != nil {
		return nil, err
	}
	reqID := strconv.FormatUint(c.reqSeq.Add(1), 10)
	ch := make(chan t3RPCFrame, 1)
	c.pendingMu.Lock()
	c.pending[reqID] = ch
	c.pendingMu.Unlock()
	defer func() {
		c.pendingMu.Lock()
		delete(c.pending, reqID)
		c.pendingMu.Unlock()
	}()

	raw, err := json.Marshal(map[string]any{
		"_tag":    "Request",
		"id":      reqID,
		"tag":     tag,
		"payload": payload,
		"headers": []any{},
	})
	if err != nil {
		return nil, err
	}
	if err := conn.WriteText(raw); err != nil {
		conn.Close()
		return nil, err
	}
	callCtx, cancel := context.WithTimeout(ctx, t3WSRPCTimeout)
	defer cancel()
	select {
	case <-callCtx.Done():
		return nil, callCtx.Err()
	case frame, ok := <-ch:
		if !ok {
			return nil, errors.New("t3 ws connection closed")
		}
		if frame.Exit == nil {
			return nil, errors.New("t3 ws missing exit payload")
		}
		if frame.Exit.Tag != "Success" {
			return nil, fmt.Errorf("t3 rpc %s failed: %s", tag, agentobs.TruncateUTF8(agentobs.RedactString(string(frame.Exit.Cause)), 200))
		}
		return frame.Exit.Value, nil
	}
}

func (c *t3WSClient) ListThreads(ctx context.Context) ([]t3ThreadEntry, error) {
	_, ready, err := c.ensureConnected(ctx)
	if err != nil {
		return nil, err
	}
	waitCtx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	select {
	case <-ready:
	case <-waitCtx.Done():
		return nil, waitCtx.Err()
	}
	c.mu.Lock()
	out := make([]t3ThreadEntry, 0, len(c.threads))
	for _, th := range c.threads {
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

const (
	t3SnapshotJSONMaxBytes = 112 * 1024
	t3MaxProjectionMsgs    = 50
	t3MaxWorkItemsInitial  = 64
	t3MaxWorkItemsCompact  = 24
	t3MaxPlansInitial      = 12
	t3MaxTurnDiffsInitial  = 16
	t3MaxTurnDiffsCompact  = 6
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
	switch status {
	case "preparing", "queued", "starting", "running", "waiting":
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

	omittedMsgs := 0
	msgs := proj.Messages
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
		fill(&entry.ProviderInstanceID, cached.ProviderInstanceID)
		fill(&entry.Model, cached.Model)
		fill(&entry.Branch, cached.Branch)
		fill(&entry.WorktreePath, cached.WorktreePath)
		fill(&entry.RuntimeMode, cached.RuntimeMode)
		fill(&entry.InteractionMode, cached.InteractionMode)
		fill(&entry.UpdatedAt, cached.UpdatedAt)
		fill(&entry.ActiveRunID, cached.ActiveRunID)
		fill(&entry.ActiveRunStartedAt, cached.ActiveRunStartedAt)
		fill(&entry.LastError, cached.LastError)
		fill(&entry.Status, cached.Status)
		if entry.ItemCount == 0 {
			entry.ItemCount = cached.ItemCount
		}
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
	// runtimeRequests, and turnItems (proj.Thread in V2 does not carry status/lastError).
	var activeRunID, activeRunStatus, activeRunStartedAt string
	var latestRunID, latestRunStatus string
	for _, r := range proj.Runs {
		latestRunID = r.ID
		latestRunStatus = r.Status
		if isActiveT3RunStatus(r.Status) {
			activeRunID = r.ID
			activeRunStatus = r.Status
			started := r.WorkStartedAt
			if started == "" {
				started = r.StartedAt
			}
			if started == "" {
				started = r.RequestedAt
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
			if entry.WaitingForInput || activeRunStatus == "waiting" {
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
		for _, ps := range proj.ProviderSessions {
			if ps.Status == "running" && entry.Status == "" {
				entry.Status = "running"
			} else if ps.Status == "waiting" && entry.Status == "" {
				entry.Status = "waiting"
			} else if ps.Status == "error" && entry.Status == "" {
				entry.Status = "failed"
			}
		}
		if entry.Status == "" {
			if entry.WaitingForInput {
				entry.Status = "waiting"
			} else {
				entry.Status = "idle"
			}
		}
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
		Text        string                `json:"text"`
		Streaming   bool                  `json:"streaming,omitempty"`
		CreatedAt   string                `json:"created_at,omitempty"`
		UpdatedAt   string                `json:"updated_at,omitempty"`
		Attachments []t3MessageAttachment `json:"attachments,omitempty"`
	}
	type wirePayload struct {
		SchemaVersion      int                `json:"schema_version"`
		Title              string             `json:"title,omitempty"`
		Status             string             `json:"status,omitempty"`
		Model              string             `json:"model,omitempty"`
		Error              string             `json:"error,omitempty"`
		Branch             string             `json:"branch,omitempty"`
		WorktreePath       string             `json:"worktree_path,omitempty"`
		RuntimeMode        string             `json:"runtime_mode,omitempty"`
		InteractionMode    string             `json:"interaction_mode,omitempty"`
		LiveActivity       string             `json:"live_activity,omitempty"`
		ActiveRunStartedAt string             `json:"active_run_started_at,omitempty"`
		OmittedMessages    int                `json:"omitted_messages,omitempty"`
		Messages           []wireMsg          `json:"messages"`
		WorkItems          []t3WorkItem       `json:"work_items,omitempty"`
		Plans              []t3Plan           `json:"plans,omitempty"`
		TurnDiffs          []t3TurnDiff       `json:"turn_diffs,omitempty"`
		PendingRequests    []t3PendingRequest `json:"pending_requests,omitempty"`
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
		SchemaVersion:      2,
		Title:              t3Scrub(resp.Thread.Title, 256),
		Status:             resp.Thread.Status,
		Model:              t3Scrub(model, 256),
		Error:              errStr,
		Branch:             t3Scrub(resp.Thread.Branch, 256),
		WorktreePath:       t3Scrub(resp.Thread.WorktreePath, 512),
		RuntimeMode:        t3Scrub(resp.Thread.RuntimeMode, 64),
		InteractionMode:    t3Scrub(resp.Thread.InteractionMode, 64),
		LiveActivity:       t3Scrub(resp.LiveActivity, 256),
		ActiveRunStartedAt: resp.Thread.ActiveRunStartedAt,
		OmittedMessages:    resp.OmittedMessages,
		Messages:           msgs,
		WorkItems:          workItems,
		Plans:              plans,
		TurnDiffs:          turnDiffs,
		PendingRequests:    scrubPendingRequests(resp.PendingRequests),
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

func t3RandomID(prefix string) string {
	var b [12]byte
	_, _ = rand.Read(b[:])
	return prefix + hex.EncodeToString(b[:])
}

func (c *t3WSClient) SendMessage(ctx context.Context, threadID, text string) error {
	cmd := map[string]any{
		"type":           "message.dispatch",
		"commandId":      t3RandomID("cmd:spawn:"),
		"threadId":       threadID,
		"messageId":      t3RandomID("msg:spawn:"),
		"text":           text,
		"attachments":    []any{},
		"createdBy":      "user",
		"creationSource": "web",
		"dispatchMode":   map[string]any{"type": "start_immediately"},
	}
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
	cmd := map[string]any{
		"type":      "thread.stop",
		"commandId": t3RandomID("cmd:spawn:"),
		"threadId":  threadID,
		"reason":    "Stopped from Spawn",
	}
	_, stopErr := c.call(ctx, "orchestration.dispatchCommand", cmd)
	if stopErr == nil {
		return nil
	}
	if runID := c.lookupActiveRunID(ctx, threadID); runID != "" {
		intCmd := map[string]any{
			"type":      "run.interrupt",
			"commandId": t3RandomID("cmd:spawn:"),
			"threadId":  threadID,
			"runId":     runID,
			"reason":    "Stopped from Spawn",
		}
		if _, err := c.call(ctx, "orchestration.dispatchCommand", intCmd); err == nil {
			return nil
		}
	}
	return stopErr
}

func (c *t3WSClient) RespondRuntimeRequest(ctx context.Context, threadID, requestID, decision, feedback string, answers map[string]string) (string, error) {
	if decision == "dismiss" && len(answers) == 0 {
		cmd := map[string]any{
			"type":      "thread.user-input.dismiss",
			"commandId": t3RandomID("cmd:spawn:"),
			"threadId":  threadID,
			"requestId": requestID,
		}
		if _, err := c.call(ctx, "orchestration.dispatchCommand", cmd); err != nil {
			return "", err
		}
		return "dismissed", nil
	}
	cmd := map[string]any{
		"type":      "runtime-request.respond",
		"commandId": t3RandomID("cmd:spawn:"),
		"threadId":  threadID,
		"requestId": requestID,
	}
	if decision != "" {
		cmd["decision"] = decision
	}
	if feedback != "" {
		cmd["feedback"] = feedback
	}
	if len(answers) > 0 {
		cmd["answers"] = answers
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
