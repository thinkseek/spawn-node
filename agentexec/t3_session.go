package agentexec

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	mathrand "math/rand/v2"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

const (
	t3WSProtocolVersion   = "2"
	t3WSMaxFrameBytes     = 32 << 20
	t3WSConnectTimeout    = 5 * time.Second
	t3WSRPCTimeout        = 10 * time.Second
	t3WSCloseWriteTimeout = 100 * time.Millisecond
	t3WSWriteTimeout      = 10 * time.Second
	t3HomeLabelKey        = "spawn.t3_home"
)

var (
	t3WSPingInterval, t3WSReadDeadline, t3WSReconnectBase, t3WSReconnectMax, t3WSStableResetAfter = 18 * time.Second, 45 * time.Second, 500 * time.Millisecond, 30 * time.Second, 30 * time.Second
	t3WSCtrlQueueSize, t3WSAckQueueSize, t3ProcessStartSkew                                       = 64, 1024, 30 * time.Second
	t3WSTokenRedacted                                                                             = "[REDACTED]"
	t3NowFn, t3ProcStartTimeFn, t3FileOwnerUIDFn, t3RandFloatFn, t3WSJitterFn                     = time.Now, t3DefaultProcStartTime, t3DefaultFileOwnerUID, func() float64 { return mathrand.Float64() }, t3DefaultJitter
)

type t3ServerRuntime struct {
	Version       int    `json:"version"`
	PID           int    `json:"pid"`
	Host          string `json:"host"`
	Port          int    `json:"port"`
	Origin        string `json:"origin"`
	StartedAt     string `json:"startedAt"`
	ServerVersion string `json:"serverVersion"`
}
type t3WSUpgradeError struct{ StatusCode int }

func (e *t3WSUpgradeError) Error() string {
	return fmt.Sprintf("t3 ws upgrade failed: HTTP %d", e.StatusCode)
}
func isT3Unauthorized(err error) bool {
	var ue *t3WSUpgradeError
	return errors.As(err, &ue) && ue.StatusCode == http.StatusUnauthorized
}
func redactT3Token(s, token string) string {
	if token == "" {
		return s
	}
	return strings.ReplaceAll(s, token, t3WSTokenRedacted)
}
func sanitizeT3Error(err error, token string) error {
	if err == nil {
		return nil
	}
	return errors.New(redactT3Token(err.Error(), token))
}
func t3HomeID(home string) string {
	p := filepath.Clean(home)
	if abs, err := filepath.Abs(home); err == nil {
		p = abs
	}
	if real, err := filepath.EvalSymlinks(p); err == nil {
		p = real
	}
	sum := sha256.Sum256([]byte(filepath.Clean(p) + ":" + strconv.Itoa(os.Geteuid())))
	return hex.EncodeToString(sum[:])[:12]
}
func t3HostLoopback(host string) bool {
	h := strings.ToLower(strings.TrimSpace(host))
	ip := net.ParseIP(h)
	return h == "localhost" || (ip != nil && ip.IsLoopback())
}
func t3HostLocalBind(host string) bool {
	if t3HostLoopback(host) {
		return true
	}
	ip := net.ParseIP(strings.TrimSpace(host))
	return ip != nil && ip.IsUnspecified()
}
func t3DefaultFileOwnerUID(fi os.FileInfo) (uint32, bool) {
	if fi == nil {
		return 0, false
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok || st == nil {
		return 0, false
	}
	return uint32(st.Uid), true
}
func t3CheckRuntimeOwner(fi os.FileInfo) error {
	uid, ok := t3FileOwnerUIDFn(fi)
	if !ok {
		return errors.New("t3 runtime owner unavailable")
	}
	if uid != uint32(os.Geteuid()) {
		return fmt.Errorf("t3 runtime owner uid %d does not match euid %d", uid, os.Geteuid())
	}
	return nil
}
func t3DefaultProcStartTime(pid int) (time.Time, bool) {
	raw, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	idx := bytes.LastIndexByte(raw, ')')
	if runtime.GOOS != "linux" || pid <= 0 || err != nil || idx < 0 || idx+2 >= len(raw) {
		return time.Time{}, false
	}
	fields := strings.Fields(string(raw[idx+2:]))
	statRaw, serr := os.ReadFile("/proc/stat")
	bi := bytes.Index(statRaw, []byte("\nbtime "))
	if len(fields) <= 19 || serr != nil || bi < 0 {
		return time.Time{}, false
	}
	ticks, err1 := strconv.ParseUint(fields[19], 10, 64)
	rest := string(statRaw[bi+7:])
	sec, err2 := strconv.ParseInt(strings.TrimSpace(rest[:strings.IndexByte(rest, '\n')]), 10, 64)
	if err1 != nil || err2 != nil {
		return time.Time{}, false
	}
	return time.Unix(sec, 0).Add(time.Duration(ticks) * 10 * time.Millisecond), true
}
func t3ProcessAlive(pid int) bool {
	if pid <= 0 {
		return false
	}
	err := syscall.Kill(pid, 0)
	return err == nil || errors.Is(err, syscall.EPERM)
}

const t3ServerRuntimeMaxBytes = 64 << 10

func t3ReadServerRuntimeSecure(t3Home string) (t3ServerRuntime, error) {
	var rt t3ServerRuntime
	if !filepath.IsAbs(t3Home) {
		return rt, errors.New("t3 home is not absolute")
	}
	dirPath := filepath.Join(filepath.Clean(t3Home), "userdata")
	dir, err := os.OpenFile(dirPath, os.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if err != nil {
		return rt, err
	}
	defer dir.Close()
	dfi, err := dir.Stat()
	if err != nil {
		return rt, err
	}
	if !dfi.IsDir() {
		return rt, errors.New("t3 runtime path unsafe")
	}
	if err := t3CheckRuntimeOwner(dfi); err != nil {
		return rt, err
	}
	f, err := openAt(dir, "server-runtime.json", syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK)
	if err != nil {
		return rt, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return rt, err
	}
	if !fi.Mode().IsRegular() {
		return rt, errors.New("t3 runtime path unsafe")
	}
	if err := t3CheckRuntimeOwner(fi); err != nil {
		return rt, err
	}
	raw, err := io.ReadAll(io.LimitReader(f, t3ServerRuntimeMaxBytes+1))
	if err != nil {
		return rt, err
	}
	if len(raw) > t3ServerRuntimeMaxBytes {
		return rt, errors.New("t3 server-runtime.json is too large")
	}
	if err := json.Unmarshal(raw, &rt); err != nil {
		return rt, err
	}
	fail := func(msg string) (t3ServerRuntime, error) { return rt, errors.New(msg) }
	if rt.Port <= 0 || rt.Port > 65535 {
		return fail("t3 server-runtime.json invalid port")
	}
	if rt.Origin != "" {
		if u, err := url.Parse(rt.Origin); err != nil || u.Host == "" || !t3HostLoopback(u.Hostname()) {
			return fail("t3 server origin is not loopback")
		}
	}
	if (rt.Host != "" && !t3HostLocalBind(rt.Host)) || (rt.PID > 0 && !t3ProcessAlive(rt.PID)) {
		return fail("t3 server host/pid unsafe")
	}
	if rt.PID > 0 && rt.StartedAt != "" {
		started, err := time.Parse(time.RFC3339Nano, rt.StartedAt)
		if err != nil {
			return fail("t3 server startedAt invalid")
		}
		if procStart, ok := t3ProcStartTimeFn(rt.PID); ok && (procStart.Sub(started) > t3ProcessStartSkew || started.Sub(procStart) > t3ProcessStartSkew) {
			return fail("t3 server pid start-time mismatch")
		}
	}
	return rt, nil
}
func readT3ServerRuntime(t3Home string) (t3ServerRuntime, bool) {
	rt, err := t3ReadServerRuntimeSecure(t3Home)
	return rt, err == nil
}
func t3WSAddrForRuntime(rt t3ServerRuntime) (string, error) {
	if rt.Origin != "" {
		u, err := url.Parse(rt.Origin)
		if err != nil || u.Host == "" || !t3HostLoopback(u.Hostname()) {
			return "", fmt.Errorf("refusing non-loopback T3 server origin %q", rt.Origin)
		}
		return u.Host, nil
	}
	if rt.Host != "" && !t3HostLocalBind(rt.Host) {
		return "", fmt.Errorf("refusing non-loopback T3 server host %q", rt.Host)
	}
	return net.JoinHostPort("127.0.0.1", strconv.Itoa(rt.Port)), nil
}

type t3WSWriter struct {
	conn     *t3WSConn
	ctrlCh   chan t3WSFrame
	ackMu    sync.Mutex
	ackSet   map[string]struct{}
	ackMax   int
	ackCh    chan struct{}
	stopCh   chan struct{}
	stopOnce sync.Once
}
type t3WSFrame struct {
	op      byte
	payload []byte
}

var errT3WSWriterFull = errors.New("t3 ws writer queue full")

func newT3WSWriter(conn *t3WSConn, ctrlCap, ackMax int) *t3WSWriter {
	return &t3WSWriter{conn: conn, ctrlCh: make(chan t3WSFrame, ctrlCap), ackSet: map[string]struct{}{}, ackMax: ackMax, ackCh: make(chan struct{}, 1), stopCh: make(chan struct{})}
}
func (w *t3WSWriter) Start() { go w.loop() }
func (w *t3WSWriter) Stop() {
	w.stopOnce.Do(func() { close(w.stopCh); w.conn.Close() })
}
func (w *t3WSWriter) loop() {
	defer w.Stop()
	for {
		select {
		case f := <-w.ctrlCh:
			if w.writeFrame(f) != nil {
				return
			}
			continue
		default:
		}
		if id, ok := w.popAck(); ok {
			payload, _ := json.Marshal(map[string]any{"_tag": "Ack", "requestId": id})
			if w.conn.WriteText(payload) != nil {
				return
			}
			continue
		}
		select {
		case <-w.stopCh:
			return
		case f := <-w.ctrlCh:
			if w.writeFrame(f) != nil {
				return
			}
		case <-w.ackCh:
		}
	}
}
func (w *t3WSWriter) writeFrame(f t3WSFrame) error {
	switch f.op {
	case 0x9:
		return w.conn.WritePing(f.payload)
	case 0xA:
		return w.conn.WritePong(f.payload)
	}
	return w.conn.WriteText(f.payload)
}
func (w *t3WSWriter) popAck() (string, bool) {
	w.ackMu.Lock()
	defer w.ackMu.Unlock()
	for id := range w.ackSet {
		delete(w.ackSet, id)
		return id, true
	}
	return "", false
}
func (w *t3WSWriter) enqueue(op byte, payload []byte, ctx context.Context, nonblock bool) error {
	f := t3WSFrame{op: op, payload: payload}
	if nonblock {
		select {
		case w.ctrlCh <- f:
			return nil
		case <-w.stopCh:
			return net.ErrClosed
		default:
			return errT3WSWriterFull
		}
	}
	select {
	case w.ctrlCh <- f:
		return nil
	case <-w.stopCh:
		return net.ErrClosed
	case <-ctx.Done():
		return ctx.Err()
	}
}
func (w *t3WSWriter) EnqueueControl(op byte, payload []byte) error {
	return w.enqueue(op, payload, nil, true)
}
func (w *t3WSWriter) EnqueueRequest(ctx context.Context, payload []byte) error {
	return w.enqueue(0x1, payload, ctx, false)
}
func (w *t3WSWriter) EnqueueAck(reqID string) error {
	if reqID == "" {
		return nil
	}
	w.ackMu.Lock()
	if _, ok := w.ackSet[reqID]; !ok {
		if len(w.ackSet) >= w.ackMax {
			w.ackMu.Unlock()
			return errT3WSWriterFull
		}
		w.ackSet[reqID] = struct{}{}
	}
	w.ackMu.Unlock()
	select {
	case w.ackCh <- struct{}{}:
	default:
	}
	return nil
}

type t3ShellReadyState struct {
	ch   chan struct{}
	once sync.Once
}

func (s *t3ShellReadyState) close() {
	if s != nil {
		s.once.Do(func() { close(s.ch) })
	}
}

type t3WSClient struct {
	backend                                  *ObserveBackend
	home                                     string
	bin                                      string
	mu                                       sync.Mutex
	closed                                   bool
	conn                                     *t3WSConn
	hostPort                                 string
	token                                    string
	shellReqID                               string
	shellReady                               chan struct{}
	shellReadyState                          *t3ShellReadyState
	shellSeq                                 uint64
	shellSeqKnown                            bool
	shellNeedsFull                           bool
	shellResyncFlag                          bool
	shellUsedAfter                           bool
	shellProjects                            map[string]t3ProjectEntry
	threads                                  map[string]t3ThreadEntry
	activeRuns                               map[string]string
	lastAttempt, nextDialAt, connectAt       time.Time
	gen                                      uint64
	dialing                                  bool
	dialDone, stopCh, lostCh                 chan struct{}
	dialT3                                   func(context.Context, string, string) (*t3WSConn, error)
	backoffAttempt, maxSubBytes, maxSubItems int
	pingInterval, readDeadline, stableAfter  time.Duration
	threadSubs                               map[string]*t3ThreadSub
	threadReqIndex                           map[string]string
	stopOnce, supervisorOnce                 sync.Once
	pendingMu                                sync.Mutex
	pending                                  map[string]t3PendingRPC
	reqSeq                                   atomic.Uint64
}
type t3PendingRPC struct {
	ch  chan t3RPCFrame
	gen uint64
}

func newT3WSClient(b *ObserveBackend, home, bin string) *t3WSClient {
	return &t3WSClient{backend: b, home: home, bin: bin, threads: map[string]t3ThreadEntry{}, activeRuns: map[string]string{}, pending: map[string]t3PendingRPC{}, shellProjects: map[string]t3ProjectEntry{}, threadSubs: map[string]*t3ThreadSub{}, threadReqIndex: map[string]string{}, stopCh: make(chan struct{}), lostCh: make(chan struct{}, 1), pingInterval: t3WSPingInterval, readDeadline: t3WSReadDeadline, stableAfter: t3WSStableResetAfter, maxSubBytes: t3ThreadSubMaxBytes, maxSubItems: t3ThreadSubMaxItems}
}
func (c *t3WSClient) Close() {
	c.stopOnce.Do(func() { close(c.stopCh) })
	c.mu.Lock()
	c.closed = true
	conn, st := c.conn, c.shellReadyState
	c.conn = nil
	c.mu.Unlock()
	st.close()
	if conn != nil {
		if conn.writer != nil {
			conn.writer.Stop()
		}
		conn.Close()
	}
}
func t3DefaultJitter(d time.Duration) time.Duration {
	if d <= 0 {
		return d
	}
	return time.Duration(float64(d) * (0.8 + 0.4*t3RandFloatFn()))
}
func t3BackoffDelay(attempt int) time.Duration {
	attempt = min(max(attempt, 1), 20)
	d := t3WSReconnectBase << (attempt - 1)
	if attempt >= 20 || d <= 0 || d > t3WSReconnectMax {
		d = t3WSReconnectMax
	}
	return t3WSJitterFn(d)
}
func (c *t3WSClient) scheduleRetryLocked() {
	c.backoffAttempt = min(max(c.backoffAttempt+1, 1), 30)
	c.nextDialAt = t3NowFn().Add(t3BackoffDelay(c.backoffAttempt))
}
func (c *t3WSClient) issueToken(ctx context.Context) (string, error) {
	if c.backend == nil {
		return "", errors.New("t3 auth unavailable")
	}
	runCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	out, err := c.backend.runT3(runCtx, c.bin, []string{"auth", "session", "issue", "--base-dir", c.home, "--scope", "orchestration:read", "--scope", "orchestration:operate", "--ttl", "7d", "--label", "spawn-node", "--token-only"}, "")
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
	dial := c.dialT3
	if dial == nil {
		dial = dialT3WS
	}
	if tok == "" {
		fresh, err := c.issueToken(ctx)
		if err != nil {
			return nil, "", sanitizeT3Error(err, "")
		}
		tok = fresh
	}
	conn, err := dial(ctx, hostPort, tok)
	if err != nil && isT3Unauthorized(err) {
		fresh, tokErr := c.issueToken(ctx)
		if tokErr != nil {
			return nil, "", sanitizeT3Error(tokErr, tok)
		}
		tok = fresh
		conn, err = dial(ctx, hostPort, tok)
	}
	if err != nil {
		return nil, "", sanitizeT3Error(err, tok)
	}
	return conn, tok, nil
}
func (c *t3WSClient) shellPayloadLocked() map[string]any {
	payload := map[string]any{"omitOlderSettled": true, "omitIdleSubagents": true, "acceptShellDeltas": true, "requestCompletionMarker": true}
	if !c.shellNeedsFull && c.shellSeqKnown && c.shellSeq > 0 {
		payload["afterSequence"] = c.shellSeq
		c.shellUsedAfter = true
	} else {
		c.shellUsedAfter = false
	}
	return payload
}
func (c *t3WSClient) shellSubscribeFrame(reqID string, payload map[string]any) ([]byte, error) {
	return json.Marshal(map[string]any{"_tag": "Request", "id": reqID, "tag": "orchestration.subscribeShell", "payload": payload, "headers": []any{}})
}
func (c *t3WSClient) requestShellResubscribe(conn *t3WSConn, writer *t3WSWriter, full bool, ctx context.Context) error {
	c.mu.Lock()
	if c.conn != conn || writer == nil {
		c.mu.Unlock()
		return errors.New("t3 ws connection changed")
	}
	if full {
		c.shellNeedsFull, c.shellSeqKnown, c.shellSeq = false, false, 0
	}
	reqID := strconv.FormatUint(c.reqSeq.Add(1), 10)
	state := &t3ShellReadyState{ch: make(chan struct{})}
	old := c.shellReadyState
	c.shellReqID, c.shellReady, c.shellReadyState = reqID, state.ch, state
	raw, err := c.shellSubscribeFrame(reqID, c.shellPayloadLocked())
	c.mu.Unlock()
	old.close()
	if err != nil {
		return err
	}
	if ctx != nil {
		return writer.EnqueueRequest(ctx, raw)
	}
	return writer.EnqueueControl(0x1, raw)
}
func (c *t3WSClient) ensureConnected(ctx context.Context) (*t3WSConn, chan struct{}, error) {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return nil, nil, net.ErrClosed
	}
	c.mu.Unlock()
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
		if c.closed {
			c.mu.Unlock()
			return nil, nil, net.ErrClosed
		}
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
		if !c.nextDialAt.IsZero() && t3NowFn().Before(c.nextDialAt) {
			c.mu.Unlock()
			return nil, nil, errors.New("t3 ws reconnect backoff")
		}
		oldConn, tok := c.conn, c.token
		c.conn = nil
		c.dialing = true
		done := make(chan struct{})
		c.dialDone = done
		c.mu.Unlock()
		if oldConn != nil {
			if oldConn.writer != nil {
				oldConn.writer.Stop()
			}
			oldConn.Close()
		}
		conn, tok, err := c.dialConn(ctx, hostPort, tok)
		if err == nil {
			writer := newT3WSWriter(conn, t3WSCtrlQueueSize, t3WSAckQueueSize)
			conn.writer = writer
			conn.lastPong.Store(t3NowFn().UnixNano())
			c.mu.Lock()
			if c.closed {
				c.dialing = false
				if c.dialDone == done {
					c.dialDone = nil
				}
				c.mu.Unlock()
				writer.Stop()
				conn.Close()
				close(done)
				return nil, nil, net.ErrClosed
			}
			state := &t3ShellReadyState{ch: make(chan struct{})}
			shellID := strconv.FormatUint(c.reqSeq.Add(1), 10)
			gen := c.gen + 1
			c.gen, conn.gen = gen, gen
			c.conn, c.hostPort, c.token = conn, hostPort, tok
			c.shellReqID, c.shellReady, c.shellReadyState = shellID, state.ch, state
			c.connectAt, c.nextDialAt = t3NowFn(), time.Time{}
			raw, merr := c.shellSubscribeFrame(shellID, c.shellPayloadLocked())
			if merr == nil {
				writer.Start()
				go c.readLoop(conn, shellID, state.ch, gen)
			}
			c.mu.Unlock()
			if merr == nil {
				merr = writer.EnqueueRequest(ctx, raw)
			}
			if merr == nil {
				c.mu.Lock()
				c.dialing, c.dialDone = false, nil
				closed := c.closed || c.conn != conn
				c.mu.Unlock()
				close(done)
				if closed {
					writer.Stop()
					conn.Close()
					state.close()
					return nil, nil, net.ErrClosed
				}
				c.resubscribeThreadSubsOnConn(conn, gen)
				c.startSupervisor()
				return conn, state.ch, nil
			}
			err = merr
			writer.Stop()
			conn.Close()
			state.close()
		}
		c.mu.Lock()
		c.dialing = false
		if c.dialDone == done {
			c.dialDone = nil
		}
		if c.conn != nil && c.conn.gen == c.gen && c.token == tok {
			c.conn = nil
		}
		if c.closed {
			c.mu.Unlock()
			close(done)
			return nil, nil, net.ErrClosed
		}
		c.scheduleRetryLocked()
		c.mu.Unlock()
		close(done)
		return nil, nil, sanitizeT3Error(err, tok)
	}
}
func (c *t3WSClient) startSupervisor() { c.supervisorOnce.Do(func() { go c.supervisorLoop() }) }
func (c *t3WSClient) wakeSupervisor() {
	select {
	case c.lostCh <- struct{}{}:
	default:
	}
}
func (c *t3WSClient) supervisorLoop() {
	for {
		select {
		case <-c.stopCh:
			return
		case <-c.lostCh:
		}
		for {
			c.mu.Lock()
			if c.conn != nil {
				c.mu.Unlock()
				break
			}
			if !c.connectAt.IsZero() && t3NowFn().Sub(c.connectAt) >= c.stableAfter {
				c.backoffAttempt = 0
			}
			if c.nextDialAt.IsZero() || !c.nextDialAt.After(t3NowFn()) {
				c.scheduleRetryLocked()
			}
			next := c.nextDialAt
			c.mu.Unlock()
			if d := next.Sub(t3NowFn()); d > 0 {
				select {
				case <-c.stopCh:
					return
				case <-time.After(d):
				}
			}
			ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
			_, _, err := c.ensureConnected(ctx)
			cancel()
			if err == nil {
				break
			}
			c.mu.Lock()
			if c.closed {
				c.mu.Unlock()
				return
			}
			if c.conn == nil && !c.nextDialAt.After(t3NowFn()) {
				c.scheduleRetryLocked()
			}
			c.mu.Unlock()
		}
	}
}
func (c *t3WSClient) readLoop(conn *t3WSConn, shellID string, ready chan struct{}, gen uint64) {
	c.mu.Lock()
	passedState := c.shellReadyState
	if passedState == nil || passedState.ch != ready {
		passedState = &t3ShellReadyState{ch: ready}
	}
	c.mu.Unlock()
	defer func() {
		passedState.close()
		c.mu.Lock()
		wasCurrent := c.conn == conn
		if wasCurrent {
			if c.shellReadyState != nil && c.shellReadyState != passedState {
				c.shellReadyState.close()
			}
			c.conn = nil
			c.markThreadSubsDisconnectedLocked(conn.gen)
		}
		c.mu.Unlock()
		if conn.writer != nil {
			conn.writer.Stop()
		}
		conn.Close()
		c.failPendingForGen(gen)
		if wasCurrent {
			c.wakeSupervisor()
		}
	}()
	deadline := c.readDeadline
	_ = conn.SetReadDeadline(t3NowFn().Add(deadline))
	stopKeepalive := make(chan struct{})
	defer close(stopKeepalive)
	if conn.writer != nil {
		go c.keepaliveLoop(conn, conn.writer, stopKeepalive)
	}
	for {
		op, payload, err := conn.ReadMessage()
		if err != nil {
			return
		}
		_ = conn.SetReadDeadline(t3NowFn().Add(deadline))
		if op == 0x9 {
			if conn.writer == nil || conn.writer.EnqueueControl(0xA, payload) != nil {
				return
			}
			continue
		}
		if op == 0xA {
			conn.lastPong.Store(t3NowFn().UnixNano())
			continue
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
			c.mu.Lock()
			isShell := c.conn == conn && reqID != "" && reqID == c.shellReqID
			state, usedAfter := c.shellReadyState, c.shellUsedAfter
			c.mu.Unlock()
			if isShell {
				if f.Tag == "Chunk" {
					c.applyShellChunks(f.Values, func() {
						if state != nil {
							state.close()
						} else {
							passedState.close()
						}
					})
					if conn.writer != nil {
						_ = conn.writer.EnqueueAck(reqID)
					}
					c.mu.Lock()
					resync := c.shellResyncFlag
					c.shellResyncFlag = false
					c.mu.Unlock()
					if resync && c.requestShellResubscribe(conn, conn.writer, true, nil) != nil {
						return
					}
				} else if f.Tag == "Exit" && (!usedAfter || c.requestShellResubscribe(conn, conn.writer, true, nil) != nil) {
					return
				}
				continue
			}
			if c.handleThreadChunk(reqID, conn, f) {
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
func (c *t3WSClient) keepaliveLoop(conn *t3WSConn, writer *t3WSWriter, stop <-chan struct{}) {
	interval, deadline := c.pingInterval, c.readDeadline
	tk, payload := time.NewTicker(interval), []byte("spawn-t3")
	defer tk.Stop()
	for {
		select {
		case <-stop:
			return
		case <-tk.C:
			if t3NowFn().UnixNano()-conn.lastPong.Load() > int64(deadline) || writer.EnqueueControl(0x9, payload) != nil {
				conn.Close()
				return
			}
		}
	}
}
func (c *t3WSClient) failPendingForGen(gen uint64) {
	c.pendingMu.Lock()
	defer c.pendingMu.Unlock()
	for id, p := range c.pending {
		if p.gen == gen {
			delete(c.pending, id)
			close(p.ch)
		}
	}
}
