package agentexec

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/thinkseek/spawn-node/agentobs"
	"github.com/thinkseek/spawn-node/proto"
)

const (
	// tmuxPTYTerm is the terminal capability advertised to the tmux attach
	// client on the PTY. xterm-256color covers arrows, function keys,
	// Alt combos and the TUI features Claude Code / vim rely on.
	tmuxPTYTerm = "xterm-256color"

	// tmuxPTYWriteDeadline bounds a single master write so a full PTY input
	// queue (a stalled attach client) cannot block the bridge read loop.
	tmuxPTYWriteDeadline = 5 * time.Second

	// tmuxPTYInitialCreditWindow is the initial send allowance (256 KiB) before
	// the gateway must replenish credit via attach_credit frames.
	tmuxPTYInitialCreditWindow int64 = 256 * 1024

	// tmuxPTYMaxCreditWindow caps the credit window (1 MiB) to bound memory
	// and backpressure bursts; matches spec/cairn/pty_credit.ca.
	tmuxPTYMaxCreditWindow int64 = 1024 * 1024

	// tmuxPTYReadChunkSize caps each individual PTY master read.
	tmuxPTYReadChunkSize = 32 * 1024
)

var (
	_ agentobs.BridgeAttachStream = (*tmuxPTYAttachStream)(nil)
	_ agentobs.BridgeAttachStream = (*tmuxPollingAttachStream)(nil)
	_ agentobs.BridgeAttachStream = (*herdrAttachHandle)(nil)
)

// withTermEnv returns env with every inherited TERM entry removed and a
// single authoritative TERM=<term> appended (see withTermEnvForOS).
func withTermEnv(env []string, term string) []string {
	return withTermEnvForOS(env, term, runtime.GOOS)
}

// withTermEnvForOS is withTermEnv for goos. On darwin, a launchd-started
// node has no LANG/LC_ALL/LC_CTYPE, so the PTY child would fall back to
// the C locale and mangle UTF-8; when none of them is non-empty, empty
// LC_CTYPE= entries are dropped and LC_CTYPE=en_US.UTF-8 is appended.
func withTermEnvForOS(env []string, term, goos string) []string {
	out := make([]string, 0, len(env)+2)
	hasLocale := false
	for _, kv := range env {
		if strings.HasPrefix(kv, "TERM=") {
			continue
		}
		if k, v, _ := strings.Cut(kv, "="); v != "" && (k == "LANG" || k == "LC_ALL" || k == "LC_CTYPE") {
			hasLocale = true
		}
		out = append(out, kv)
	}
	out = append(out, "TERM="+term)
	if goos == "darwin" && !hasLocale {
		out = append(slices.DeleteFunc(out, func(kv string) bool { return kv == "LC_CTYPE=" }), "LC_CTYPE=en_US.UTF-8")
	}
	return out
}

// tmuxPTYAttachStream is a ttyd-grade native PTY attach: a real Unix PTY
// backs a `tmux attach-session` client, every master read is emitted as a
// raw WireData byte stream (no capture-pane polling, no full-screen
// redraw flashes), and Write/Resize drive the PTY directly.
type tmuxPTYAttachStream struct {
	pty         ptyDevice
	cmd         *exec.Cmd
	emit        func(byte, []byte) bool
	interactive bool
	initCols    uint16
	initRows    uint16
	waitCh      chan error

	mu     sync.Mutex
	closed bool

	creditMu   sync.Mutex
	creditCond *sync.Cond
	credit     SpawnPtyCreditCreditState
}

func newTmuxPTYAttachStream(ptyDev ptyDevice, cmd *exec.Cmd, emit func(byte, []byte) bool, interactive bool, cols, rows uint16, initialCredit, maxCredit int64) *tmuxPTYAttachStream {
	st := &tmuxPTYAttachStream{
		pty:         ptyDev,
		cmd:         cmd,
		emit:        emit,
		interactive: interactive,
		initCols:    cols,
		initRows:    rows,
		waitCh:      make(chan error, 1),
		credit:      SpawnPtyCreditInitWindow(initialCredit, maxCredit),
	}
	st.creditCond = sync.NewCond(&st.creditMu)
	return st
}

// Credit replenishes the Cairn-verified send credit window and wakes a
// backpressure-paused read loop. Returns os.ErrClosed once closed.
func (t *tmuxPTYAttachStream) Credit(delta uint32) error {
	t.creditMu.Lock()
	defer t.creditMu.Unlock()
	if t.credit.Closed {
		return os.ErrClosed
	}
	if delta == 0 {
		return nil
	}
	t.credit = SpawnPtyCreditGrantCredit(t.credit, int64(delta))
	if t.creditCond != nil {
		t.creditCond.Broadcast()
	}
	return nil
}

// Write injects raw keyboard bytes into the PTY master. The kernel delivers
// them to the tmux attach client's controlling terminal exactly like a real
// keyboard: printable text, Enter (CR), Ctrl-C, Esc, Tab, arrow sequences,
// paste bytes and UTF-8/IME input all pass through unmodified.
func (t *tmuxPTYAttachStream) Write(data []byte) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.closed {
		return os.ErrClosed
	}
	if !t.interactive {
		return errors.New("tmux PTY attach is observe-only; write refused")
	}
	if len(data) == 0 {
		return nil
	}
	if len(data) > proto.MaxBridgeInteractiveDataPayload {
		return fmt.Errorf("tmux PTY write payload exceeds %d bytes", proto.MaxBridgeInteractiveDataPayload)
	}
	if wd, ok := t.pty.(interface{ SetWriteDeadline(time.Time) error }); ok {
		_ = wd.SetWriteDeadline(time.Now().Add(tmuxPTYWriteDeadline))
	}
	n, err := t.pty.Write(data)
	if err != nil {
		return err
	}
	if n != len(data) {
		return fmt.Errorf("tmux PTY short write: %d/%d", n, len(data))
	}
	return nil
}

// Resize updates the PTY window size with TIOCSWINSZ; the tmux client
// receives SIGWINCH and reflows the attached session. The applied geometry
// is echoed back as a WireResize frame so the gateway's view stays aligned.
func (t *tmuxPTYAttachStream) Resize(cols, rows uint16) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.closed {
		return os.ErrClosed
	}
	if !t.interactive {
		return errors.New("tmux PTY attach is observe-only; resize refused")
	}
	if !proto.ValidBridgeResizeSize(cols, rows) {
		return fmt.Errorf("invalid tmux PTY geometry %dx%d", cols, rows)
	}
	if err := t.pty.Resize(cols, rows); err != nil {
		return err
	}
	if t.emit != nil {
		payload := proto.EncodeBridgeResizePayload(cols, rows)
		t.emit(proto.WireResize, payload[:])
	}
	return nil
}

// Close detaches the bridge from this attach. It closes the PTY master and
// terminates only the `tmux attach-session` child process; the underlying
// tmux server, session and panes keep running untouched.
func (t *tmuxPTYAttachStream) Close() {
	t.mu.Lock()
	if t.closed {
		t.mu.Unlock()
		return
	}
	t.closed = true
	ptyDev := t.pty
	cmd := t.cmd
	waitCh := t.waitCh
	t.mu.Unlock()

	t.creditMu.Lock()
	t.credit = SpawnPtyCreditCloseStream(t.credit)
	if t.creditCond != nil {
		t.creditCond.Broadcast()
	}
	t.creditMu.Unlock()

	if ptyDev != nil {
		_ = ptyDev.Close()
	}
	if cmd != nil {
		terminateAttachClient(cmd, waitCh)
	}
}

func (t *tmuxPTYAttachStream) waitSendAllowance() int64 {
	t.creditMu.Lock()
	defer t.creditMu.Unlock()
	for {
		if t.credit.Closed {
			return 0
		}
		if allowed := SpawnPtyCreditAllowedSend(t.credit); allowed > 0 {
			return allowed
		}
		t.creditCond.Wait()
	}
}

// runReadLoop streams PTY master output to the bridge as raw binary frames.
// It announces the initial geometry first so the browser terminal can size
// its grid before the first paint, then enforces Cairn-verified credit
// backpressure before every read.
func (t *tmuxPTYAttachStream) runReadLoop(emit func(byte, []byte) bool) {
	initResize := proto.EncodeBridgeResizePayload(t.initCols, t.initRows)
	if !emit(proto.WireResize, initResize[:]) {
		return
	}
	buf := make([]byte, tmuxPTYReadChunkSize)
	for {
		allowed := t.waitSendAllowance()
		if allowed <= 0 {
			return
		}
		chunk := int(min(allowed, int64(len(buf))))
		n, err := t.pty.Read(buf[:chunk])
		if n > 0 {
			t.creditMu.Lock()
			closed := t.credit.Closed
			if !closed {
				t.credit = SpawnPtyCreditConsumeSend(t.credit, int64(n))
			}
			t.creditMu.Unlock()
			if closed {
				return
			}
			if !emit(proto.WireData, buf[:n]) {
				return
			}
		}
		if err != nil {
			// PTY closed (attach client exited or stream closed): tell the
			// gateway the stream ended; the bridge removes the stream.
			emit(proto.WireClose, nil)
			return
		}
	}
}

// attachTmuxPTY focuses the target pane, opens a native PTY and runs
// `tmux [-S sock] attach-session [-r] -t <session>` on it.
func (b *ObserveBackend) attachTmuxPTY(ctx context.Context, p TmuxPane, cols, rows uint16, emit func(byte, []byte) bool, interactive bool, ptyDev ptyDevice, slave *os.File) (agentobs.BridgeAttachStream, bool, *proto.BridgeRpcError) {
	initCols, initRows := clampPTYCols(cols), clampPTYRows(rows)
	tmuxBin := b.tmuxPath()
	session := tmuxSessionName(p)

	// Focus the requested window/pane before attaching. These navigation
	// calls only move the session's active selection; they do not create,
	// destroy or resize anything.
	if rpcE := focusTmuxPane(ctx, tmuxBin, p); rpcE != nil {
		_ = ptyDev.Close()
		_ = slave.Close()
		return nil, false, rpcE
	}

	args := tmuxArgs(p.Socket, "attach-session")
	if !interactive {
		// Read-only attach for observe mode: the tmux client cannot send
		// input and does not drive the session's window size.
		args = append(args, "-r")
	}
	args = append(args, "-t", session)

	cmd := exec.Command(tmuxBin, args...)
	cmd.Stdin = slave
	cmd.Stdout = slave
	cmd.Stderr = slave
	// TERM must be exactly xterm-256color for the tmux client to emit full
	// xterm VT sequences (colors, cursor, alternate screen) for vim/Claude
	// Code TUI. Drop any inherited TERM (e.g. "dumb" under a service or
	// agent shell) instead of appending a duplicate that libc getenv would
	// resolve to the first entry.
	cmd.Env = withTermEnv(os.Environ(), tmuxPTYTerm)
	cmd.SysProcAttr = tmuxAttachSysProcAttr()
	if err := cmd.Start(); err != nil {
		_ = ptyDev.Close()
		_ = slave.Close()
		return nil, false, rpcErr(502, "tmux_error", "start tmux attach-session: "+err.Error())
	}
	// The child dup'd the slave onto fds 0/1/2 (and TIOCSCTTY targets fd 0);
	// the parent's copy is no longer needed.
	_ = slave.Close()

	st := newTmuxPTYAttachStream(ptyDev, cmd, emit, interactive, initCols, initRows, tmuxPTYInitialCreditWindow, tmuxPTYMaxCreditWindow)
	go func() { st.waitCh <- cmd.Wait() }()
	go st.runReadLoop(emit)
	return st, true, nil
}

// focusTmuxPane runs `tmux select-window -t <paneID>` and
// `tmux select-pane -t <paneID>` so a fresh attach lands on the requested
// pane even when the session's active pane differs.
func focusTmuxPane(ctx context.Context, tmuxBin string, p TmuxPane) *proto.BridgeRpcError {
	steps := [][]string{
		tmuxArgs(p.Socket, "select-window", "-t", p.PaneID),
		tmuxArgs(p.Socket, "select-pane", "-t", p.PaneID),
	}
	for _, args := range steps {
		cCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
		out, err := exec.CommandContext(cCtx, tmuxBin, args...).CombinedOutput()
		cancel()
		if err != nil {
			return rpcErr(502, "tmux_error", fmt.Sprintf("focus tmux pane %s failed: %v: %s",
				p.PaneID, err, strings.TrimSpace(string(out))))
		}
	}
	return nil
}
