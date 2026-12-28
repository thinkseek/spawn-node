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
	t3WSProtocolVersion   = "2"
	t3WSMaxFrameBytes     = 32 << 20 // 32 MiB bounded shell snapshot cap
	t3WSConnectTimeout    = 5 * time.Second
	t3WSRPCTimeout        = 10 * time.Second
	t3WSCloseWriteTimeout = 100 * time.Millisecond
	t3WSReconnectBackoff  = 2 * time.Second
)

var t3WSWriteTimeout = 10 * time.Second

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
	conn         net.Conn
	br           *bufio.Reader
	writeMu      sync.Mutex
	closed       bool
	gen          uint64
	writeTimeout time.Duration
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
	if c.writeMu.TryLock() {
		if !c.closed {
			c.closed = true
			_ = c.writeFrameDeadlineLocked(0x8, []byte{0x03, 0xe8}, time.Now().Add(t3WSCloseWriteTimeout))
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
	timeout := c.writeTimeout
	if timeout <= 0 {
		timeout = t3WSWriteTimeout
	}
	return c.writeFrameDeadlineLocked(op, payload, time.Now().Add(timeout))
}

func (c *t3WSConn) writeFrameDeadlineLocked(op byte, payload []byte, deadline time.Time) error {
	if err := c.conn.SetWriteDeadline(deadline); err != nil {
		return err
	}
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
	gen         uint64
	dialing     bool
	dialDone    chan struct{}
	dialT3      func(context.Context, string, string) (*t3WSConn, error)

	pendingMu sync.Mutex
	pending   map[string]t3PendingRPC
	reqSeq    atomic.Uint64
}

type t3PendingRPC struct {
	ch  chan t3RPCFrame
	gen uint64
}

func newT3WSClient(b *ObserveBackend, home, bin string) *t3WSClient {
	return &t3WSClient{
		backend:    b,
		home:       home,
		bin:        bin,
		threads:    map[string]t3ThreadEntry{},
		activeRuns: map[string]string{},
		pending:    map[string]t3PendingRPC{},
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

func (c *t3WSClient) dialConn(ctx context.Context, hostPort, tok string) (*t3WSConn, string, error) {
	if tok == "" {
		fresh, err := c.issueToken(ctx)
		if err != nil {
			return nil, "", err
		}
		tok = fresh
	}
	dial := c.dialT3
	if dial == nil {
		dial = dialT3WS
	}
	conn, err := dial(ctx, hostPort, tok)
	if err != nil {
		if freshTok, tokErr := c.issueToken(ctx); tokErr == nil && freshTok != tok {
			tok = freshTok
			conn, err = dial(ctx, hostPort, tok)
		}
		if err != nil {
			return nil, "", err
		}
	}
	return conn, tok, nil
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
	for {
		if err := ctx.Err(); err != nil {
			return nil, nil, err
		}
		c.mu.Lock()
		if c.dialing {
			done := c.dialDone
			c.mu.Unlock()
			select {
			case <-done:
				continue
			case <-ctx.Done():
				return nil, nil, ctx.Err()
			}
		}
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
		c.dialing = true
		done := make(chan struct{})
		c.dialDone = done
		c.mu.Unlock()
		if oldConn != nil {
			oldConn.Close()
		}

		conn, tok, err := c.dialConn(ctx, hostPort, tok)
		if err != nil {
			c.mu.Lock()
			c.dialing = false
			c.token = ""
			if c.dialDone == done {
				c.dialDone = nil
			}
			close(done)
			c.mu.Unlock()
			return nil, nil, err
		}
		ready := make(chan struct{})
		shellID := strconv.FormatUint(c.reqSeq.Add(1), 10)
		c.mu.Lock()
		gen := c.gen + 1
		c.gen = gen
		conn.gen = gen
		c.conn = conn
		c.hostPort = hostPort
		c.token = tok
		c.shellReqID = shellID
		c.shellReady = ready
		c.mu.Unlock()

		go c.readLoop(conn, shellID, ready, gen)

		subReq, _ := json.Marshal(map[string]any{
			"_tag":    "Request",
			"id":      shellID,
			"tag":     "orchestration.subscribeShell",
			"payload": map[string]any{"omitOlderSettled": true, "omitIdleSubagents": true},
			"headers": []any{},
		})
		werr := conn.WriteText(subReq)
		if werr != nil {
			conn.Close()
		}
		c.mu.Lock()
		c.dialing = false
		if c.dialDone == done {
			c.dialDone = nil
		}
		if werr != nil && c.conn == conn {
			c.conn = nil
		}
		close(done)
		c.mu.Unlock()
		if werr != nil {
			return nil, nil, werr
		}
		return conn, ready, nil
	}
}
func (c *t3WSClient) readLoop(conn *t3WSConn, shellID string, ready chan struct{}, gen uint64) {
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
		c.failPendingForGen(gen)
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
				p, ok := c.pending[reqID]
				if ok && p.gen == gen {
					delete(c.pending, reqID)
					c.pendingMu.Unlock()
					p.ch <- f
				} else {
					c.pendingMu.Unlock()
				}
			}
		}
	}
}

func (c *t3WSClient) failPendingForGen(gen uint64) {
	c.pendingMu.Lock()
	defer c.pendingMu.Unlock()
	for id, p := range c.pending {
		if p.gen != gen {
			continue
		}
		delete(c.pending, id)
		close(p.ch)
	}
}

func (c *t3WSClient) applyShellChunks(values []json.RawMessage, markReady func()) {
	changed := false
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
				changed = true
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
				changed = true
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
				changed = true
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
				changed = true
			}
		default:
			if env.Event != nil && len(env.Event.Payload) > 0 {
				if c.applyShellEvent(env.Event.Type, env.Event.Payload) {
					changed = true
				}
			}
		}
	}
	if changed && c.backend != nil {
		c.backend.notifyInventoryChange()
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
	patchStr(patch, "activityRunStatus", &cur.ActivityRunStatus, true)
	patchStr(patch, "lastError", &cur.LastError, true)
	patchStr(patch, "updatedAt", &cur.UpdatedAt, false)
	if cur.ActiveRunStartedAt == "" && cur.ActiveRunID != "" {
		patchStr(patch, "latestRunStartedAt", &cur.ActiveRunStartedAt, false)
	}
	if raw, ok := patch["runningSubagentCount"]; ok {
		if jsonRawIsNull(raw) {
			cur.RunningSubagentCount = 0
		} else {
			var v int
			if json.Unmarshal(raw, &v) == nil {
				cur.RunningSubagentCount = max(0, v)
			}
		}
	}
	if raw, ok := patch["pendingBackgroundTasks"]; ok {
		if jsonRawIsNull(raw) {
			cur.AwaitedBackgroundTasks = 0
			cur.BackgroundTaskSummary = ""
		} else {
			var tasks []t3BackgroundTaskWire
			if json.Unmarshal(raw, &tasks) == nil {
				cur.AwaitedBackgroundTasks, cur.BackgroundTaskSummary = summarizeBackgroundTasks(tasks)
			}
		}
	}
	if raw, ok := patch["blockedOnThreadWait"]; ok {
		if jsonRawIsNull(raw) {
			cur.BlockedOnThreadWait = false
		} else {
			var v bool
			if json.Unmarshal(raw, &v) == nil {
				cur.BlockedOnThreadWait = v
			}
		}
	}
	if raw, ok := patch["latestVisibleMessage"]; ok {
		if jsonRawIsNull(raw) {
			cur.LatestVisiblePreview = ""
		} else {
			var vm t3VisibleMessageWire
			if json.Unmarshal(raw, &vm) == nil {
				cur.LatestVisiblePreview = t3Scrub(vm.Text, 120)
			}
		}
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
	_, hasStatus := patch["status"]
	if !hasStatus {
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
	var p struct {
		ThreadID string `json:"threadId"`
		RunID    string `json:"runId"`
		Title    string `json:"title"`
		Status   string `json:"status"`
	}
	if json.Unmarshal(payload, &p) != nil || p.ThreadID == "" {
		return false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	cur, ok := c.threads[p.ThreadID]
	if !ok {
		cur = t3ThreadEntry{ThreadID: p.ThreadID, Title: p.Title}
	}
	prev := cur
	lo := strings.ToLower(eventType)
	subItem := isT3SubItemEvent(lo)
	switch {
	case strings.Contains(lo, "archived"), strings.Contains(lo, "deleted"):
		cur.Archived = true
	case strings.Contains(lo, "settled") && !strings.Contains(lo, "unsettled"):
		cur.Settled = true
	case strings.Contains(lo, "unsettled"):
		cur.Settled = false
	case lo == "run.started" || lo == "run.running" || lo == "message.dispatched" || (!subItem && (strings.Contains(lo, "started") || strings.Contains(lo, "dispatched"))):
		cur.Status = "running"
		cur.ActivityRunStatus = "running"
		if p.RunID != "" {
			cur.ActiveRunID = p.RunID
			c.activeRuns[p.ThreadID] = p.RunID
		}
		cur.Settled = false
	case lo == "run.completed" || lo == "run.stopped" || lo == "run.interrupted" || lo == "run.cancelled" || lo == "thread.stopped":
		if p.RunID == "" || cur.ActiveRunID == "" || cur.ActiveRunID == p.RunID {
			cur.ActiveRunID = ""
			cur.ActivityRunStatus = ""
			delete(c.activeRuns, p.ThreadID)
		}
		cur.WaitingForInput = false
		cur.Status = "idle"
		normalizeT3EntryStatus(&cur)
	case lo == "run.failed":
		if p.RunID == "" || cur.ActiveRunID == "" || cur.ActiveRunID == p.RunID {
			cur.ActiveRunID = ""
			cur.ActivityRunStatus = ""
			delete(c.activeRuns, p.ThreadID)
		}
		cur.WaitingForInput = false
		cur.Status = "failed"
		normalizeT3EntryStatus(&cur)
	case strings.Contains(lo, "runtime-request") && !strings.Contains(lo, "responded"):
		cur.WaitingForInput = true
		cur.Status = "waiting"
	case strings.Contains(lo, "runtime-request") && strings.Contains(lo, "responded"):
		cur.WaitingForInput = false
		normalizeT3EntryStatus(&cur)
	}
	if p.Title != "" && !subItem {
		cur.Title = p.Title
	}
	if p.Status != "" && !subItem {
		cur.Status = p.Status
		normalizeT3EntryStatus(&cur)
	}
	cur.UpdatedAt = time.Now().UTC().Format(time.RFC3339Nano)
	c.threads[p.ThreadID] = cur
	return cur.Status != prev.Status || cur.WaitingForInput != prev.WaitingForInput ||
		cur.Archived != prev.Archived || cur.Settled != prev.Settled ||
		cur.ActiveRunID != prev.ActiveRunID || cur.Title != prev.Title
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
		c.failPendingForGen(conn.gen)
		return nil, err
	}
	c.mu.Lock()
	alive := c.conn == conn
	c.mu.Unlock()
	if !alive {
		c.failPendingForGen(conn.gen)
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
