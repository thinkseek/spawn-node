package agentexec

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/sha1"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/textproto"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/thinkseek/spawn-node/agentobs"
	"github.com/thinkseek/spawn-node/proto"
)

const (
	ttydWSGUID         = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
	ttydMaxSessionTTL  = 30 * time.Minute
	ttydStartupTimeout = 3 * time.Second
	ttydMaxFrameSize   = 256 * 1024
)

// ttydInteractiveStream bridges one on-demand ttyd `-i <uds>` instance to
// agentobs.InteractiveStream. On Close it kills the ttyd process and removes
// the private 0700 UDS directory so zero ports or temp sockets leak.
type ttydInteractiveStream struct {
	cmd              *exec.Cmd
	conn             net.Conn
	br               *bufio.Reader
	tmpDir           string
	tmuxBin          string
	tmuxSocket       string
	ephemeralSession string
	targetWindowID   string
	targetPaneID     string
	onClose          func()
	writeMu          sync.Mutex
	inputMu          sync.Mutex
	frames           chan agentobs.ObserveFrame
	closedCh         chan struct{}
	closeOnce        sync.Once
	ttlTimer         *time.Timer
}

func openTtydTmuxStream(
	ctx context.Context,
	ttydBin string,
	tmuxBin string,
	target tmuxPaneTarget,
	cols, rows uint16,
) (agentobs.InteractiveStream, bool, *proto.BridgeRpcError) {
	return openTtydTmuxStreamWithRelease(ctx, ttydBin, tmuxBin, target, cols, rows, nil)
}

func openTtydTmuxStreamWithRelease(
	ctx context.Context,
	ttydBin string,
	tmuxBin string,
	target tmuxPaneTarget,
	cols, rows uint16,
	onClose func(),
) (agentobs.InteractiveStream, bool, *proto.BridgeRpcError) {
	handedOff := false
	defer func() {
		if !handedOff && onClose != nil {
			onClose()
		}
	}()
	if ttydBin == "" {
		return nil, false, &proto.BridgeRpcError{
			Status:  409,
			Kind:    "unsupported_interactive",
			Message: "ttyd binary is not available on this host",
		}
	}
	if tmuxBin == "" || !reTmuxSessionID.MatchString(target.SessionID) ||
		!reTmuxWindowID.MatchString(target.WindowID) || !reTmuxPaneID.MatchString(target.PaneID) {
		return nil, false, &proto.BridgeRpcError{
			Status:  409,
			Kind:    "unsupported_interactive",
			Message: "tmux pane identifiers failed validation",
		}
	}
	if target.Socket != "" {
		safeSock, err := validateSafeTmuxSocketPath(target.Socket, os.Getuid())
		if err != nil {
			return nil, false, &proto.BridgeRpcError{
				Status:  403,
				Kind:    "unsafe_socket",
				Message: fmt.Sprintf("refusing unsafe tmux socket path: %v", err),
			}
		}
		target.Socket = safeSock
	}
	if rpcErr := verifySinglePaneTmuxTarget(ctx, tmuxBin, target); rpcErr != nil {
		return nil, false, rpcErr
	}
	cols = clampTermDim(cols, target.Cols, 80, 500)
	rows = clampTermDim(rows, target.Rows, 24, 500)

	tmpDir, err := os.MkdirTemp("/tmp", "snt-")
	if err != nil {
		return nil, false, &proto.BridgeRpcError{
			Status:  500,
			Kind:    "internal",
			Message: fmt.Sprintf("create private ttyd socket dir: %v", err),
		}
	}
	_ = os.Chmod(tmpDir, 0o700)
	sockPath := filepath.Join(tmpDir, "t.sock")

	ephemeralSession := newEphemeralTtydSessionName()
	tmuxArgs := buildSafeTmuxAttachArgs(tmuxBin, target, ephemeralSession)
	// Do NOT pass -W: keep ttyd strictly read-only so browser/client bytes can
	// never drive tmux prefix keys; WriteInput delivers bytes via send-keys -H.
	ttydArgs := append([]string{"-i", sockPath, "-o", "-T", "xterm-256color", "--"}, tmuxArgs...)
	cmd := exec.Command(ttydBin, ttydArgs...)
	cmd.Env = sanitizedSubprocessEnv()
	if err := cmd.Start(); err != nil {
		_ = os.RemoveAll(tmpDir)
		return nil, false, &proto.BridgeRpcError{
			Status:  503,
			Kind:    "unavailable",
			Message: fmt.Sprintf("start ephemeral ttyd: %v", err),
		}
	}

	cleanupBoot := func() {
		stopProcessGracefully(cmd)
		killTmuxSessionBestEffort(tmuxBin, target.Socket, ephemeralSession)
		_ = os.RemoveAll(tmpDir)
	}

	conn, br, err := dialAndUpgradeTtydWS(ctx, sockPath, cols, rows)
	if err != nil {
		cleanupBoot()
		return nil, false, &proto.BridgeRpcError{
			Status:  503,
			Kind:    "unavailable",
			Message: fmt.Sprintf("connect ephemeral ttyd UDS websocket: %v", err),
		}
	}

	if rpcErr := waitEphemeralSessionIsolated(ctx, tmuxBin, target, ephemeralSession); rpcErr != nil {
		_ = conn.Close()
		cleanupBoot()
		killTmuxSessionBestEffort(tmuxBin, target.Socket, ephemeralSession)
		return nil, false, rpcErr
	}

	st := &ttydInteractiveStream{
		cmd:              cmd,
		conn:             conn,
		br:               br,
		tmpDir:           tmpDir,
		tmuxBin:          tmuxBin,
		tmuxSocket:       target.Socket,
		ephemeralSession: ephemeralSession,
		targetWindowID:   target.WindowID,
		targetPaneID:     target.PaneID,
		onClose:          onClose,
		frames:           make(chan agentobs.ObserveFrame, 32),
		closedCh:         make(chan struct{}),
	}
	st.ttlTimer = time.AfterFunc(ttydMaxSessionTTL, func() {
		_ = st.Close()
	})

	var sz [4]byte
	binary.LittleEndian.PutUint16(sz[0:2], cols)
	binary.LittleEndian.PutUint16(sz[2:4], rows)
	st.frames <- agentobs.ObserveFrame{WireType: proto.WireResize, Payload: sz[:]}

	handedOff = true
	go st.readLoop()
	go st.watchIsolation()
	return st, true, nil
}

func newEphemeralTtydSessionName() string {
	var raw [8]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return fmt.Sprintf("%s%d", ephemeralTtydTmuxSessionPrefix, time.Now().UnixNano())
	}
	return ephemeralTtydTmuxSessionPrefix + hex.EncodeToString(raw[:])
}

func probeMovedOrDeadTmuxPane(ctx context.Context, tmuxBin string, target tmuxPaneTarget) *proto.BridgeRpcError {
	args := []string{}
	if target.Socket != "" {
		args = append(args, "-S", target.Socket)
	}
	args = append(args, "display-message", "-p", "-t", target.PaneID, "#{session_id}\t#{window_id}\t#{pane_dead}")
	cmd := exec.CommandContext(ctx, tmuxBin, args...)
	cmd.Env = sanitizedSubprocessEnv()
	out, err := cmd.Output()
	if err != nil {
		return &proto.BridgeRpcError{
			Status:  404,
			Kind:    "not_found",
			Message: fmt.Sprintf("tmux pane %s no longer exists: %v", target.PaneID, err),
		}
	}
	cols := strings.SplitN(strings.TrimRight(string(out), "\r\n"), "\t", 3)
	if len(cols) != 3 {
		return &proto.BridgeRpcError{
			Status:  404,
			Kind:    "not_found",
			Message: fmt.Sprintf("tmux pane %s no longer exists", target.PaneID),
		}
	}
	if paneDead, parseErr := strconv.Atoi(strings.TrimSpace(cols[2])); parseErr != nil || paneDead != 0 {
		return &proto.BridgeRpcError{
			Status:  404,
			Kind:    "not_found",
			Message: fmt.Sprintf("tmux pane %s has exited", target.PaneID),
		}
	}
	return &proto.BridgeRpcError{
		Status:  409,
		Kind:    "pane_not_isolated",
		Message: "tmux pane target changed since discovery",
	}
}

func verifySinglePaneTmuxTarget(ctx context.Context, tmuxBin string, target tmuxPaneTarget) *proto.BridgeRpcError {
	qCtx, cancel := context.WithTimeout(ctx, 1*time.Second)
	defer cancel()
	args := []string{}
	if target.Socket != "" {
		args = append(args, "-S", target.Socket)
	}
	// Query list-panes on target.SessionID rather than display-message on target.PaneID:
	// when a grouped session (ephemeral ttyd or user-owned) shares the window, tmux
	// resolves display-message's #{session_id} to the newest grouped session instead of target.SessionID.
	args = append(args, "list-panes", "-s", "-t", target.SessionID, "-F", "#{session_id}\t#{window_id}\t#{pane_id}\t#{window_panes}\t#{pane_dead}")
	cmd := exec.CommandContext(qCtx, tmuxBin, args...)
	cmd.Env = sanitizedSubprocessEnv()
	out, err := cmd.Output()
	if err != nil {
		return probeMovedOrDeadTmuxPane(qCtx, tmuxBin, target)
	}
	for _, rawLine := range strings.Split(strings.TrimRight(string(out), "\r\n"), "\n") {
		cols := strings.SplitN(rawLine, "\t", 5)
		if len(cols) != 5 {
			continue
		}
		gotSess := strings.TrimSpace(cols[0])
		gotWin := strings.TrimSpace(cols[1])
		gotPane := strings.TrimSpace(cols[2])
		if gotPane != target.PaneID {
			continue
		}
		winPanes, parseErr := strconv.Atoi(strings.TrimSpace(cols[3]))
		paneDead, deadErr := strconv.Atoi(strings.TrimSpace(cols[4]))
		if deadErr != nil || paneDead != 0 {
			return &proto.BridgeRpcError{
				Status:  404,
				Kind:    "not_found",
				Message: fmt.Sprintf("tmux pane %s has exited", target.PaneID),
			}
		}
		if gotSess != target.SessionID || gotWin != target.WindowID {
			return &proto.BridgeRpcError{
				Status:  409,
				Kind:    "pane_not_isolated",
				Message: "tmux pane target changed since discovery",
			}
		}
		if parseErr != nil || winPanes != 1 {
			return &proto.BridgeRpcError{
				Status:  409,
				Kind:    "pane_not_isolated",
				Message: "refusing interactive ttyd on multi-pane tmux window",
			}
		}
		return nil
	}
	return probeMovedOrDeadTmuxPane(qCtx, tmuxBin, target)
}

func buildSafeTmuxAttachArgs(tmuxBin string, target tmuxPaneTarget, ephemeralSession string) []string {
	args := []string{tmuxBin}
	if target.Socket != "" {
		args = append(args, "-S", target.Socket)
	}
	if ephemeralSession != "" {
		// Isolate the active window per attached ttyd client via a grouped session
		// without setting window-scoped tmux hooks (which in tmux 3.8 mutate shared
		// window options and outlive ephemeralSession). Isolation is enforced via
		// preflight, immediate post-attach check, periodic polling, and pre-write
		// verification against ephemeralSession itself.
		args = append(args,
			"new-session", "-d", "-t", target.SessionID, "-s", ephemeralSession, ";",
			"select-window", "-t", ephemeralSession+":"+target.WindowID, ";",
			"set-hook", "-t", ephemeralSession, "client-attached",
			fmt.Sprintf("set-option -t %s destroy-unattached on", ephemeralSession), ";",
			"attach-session", "-t", ephemeralSession,
		)
		return args
	}
	args = append(args,
		"select-window", "-t", target.WindowID, ";",
		"attach-session", "-t", target.SessionID,
	)
	return args
}

func verifyEphemeralSessionIsolated(
	ctx context.Context,
	tmuxBin, sock, ephemeralSession, wantWin, wantPane string,
) error {
	qCtx, cancel := context.WithTimeout(ctx, 500*time.Millisecond)
	defer cancel()
	args := []string{}
	if sock != "" {
		args = append(args, "-S", sock)
	}
	args = append(args,
		"display-message", "-p", "-t", ephemeralSession,
		"#{window_id}\t#{pane_id}\t#{window_panes}\t#{pane_dead}",
	)
	cmd := exec.CommandContext(qCtx, tmuxBin, args...)
	cmd.Env = sanitizedSubprocessEnv()
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("tmux session %s not isolated: %w (%s)", ephemeralSession, err, string(out))
	}
	var gotWin, gotPane string
	var winPanes, paneDead int
	if n, scanErr := fmt.Sscanf(string(out), "%s %s %d %d", &gotWin, &gotPane, &winPanes, &paneDead); scanErr != nil || n != 4 {
		return fmt.Errorf("unexpected tmux isolation state %q", string(out))
	}
	if winPanes != 1 || paneDead != 0 || gotWin != wantWin || gotPane != wantPane {
		return fmt.Errorf(
			"tmux pane %s/%s drifted, exited, or split (got window=%s pane=%s panes=%d dead=%d)",
			wantWin, wantPane, gotWin, gotPane, winPanes, paneDead,
		)
	}
	return nil
}

func waitEphemeralSessionIsolated(ctx context.Context, tmuxBin string, target tmuxPaneTarget, ephemeralSession string) *proto.BridgeRpcError {
	deadline := time.Now().Add(1500 * time.Millisecond)
	if dl, ok := ctx.Deadline(); ok && dl.Before(deadline) {
		deadline = dl
	}
	for {
		err := verifyEphemeralSessionIsolated(
			ctx, tmuxBin, target.Socket, ephemeralSession, target.WindowID, target.PaneID,
		)
		if err == nil {
			return nil
		}
		if rpcErr := verifySinglePaneTmuxTarget(ctx, tmuxBin, target); rpcErr != nil {
			return rpcErr
		}
		if ctx.Err() != nil || time.Now().After(deadline) {
			return &proto.BridgeRpcError{
				Status:  409,
				Kind:    "pane_not_isolated",
				Message: err.Error(),
			}
		}
		time.Sleep(25 * time.Millisecond)
	}
}

func (s *ttydInteractiveStream) watchIsolation() {
	if s.tmuxBin == "" || s.ephemeralSession == "" {
		return
	}
	ticker := time.NewTicker(150 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-s.closedCh:
			return
		case <-ticker.C:
			if err := verifyEphemeralSessionIsolated(
				context.Background(),
				s.tmuxBin,
				s.tmuxSocket,
				s.ephemeralSession,
				s.targetWindowID,
				s.targetPaneID,
			); err != nil {
				_ = s.Close()
				return
			}
		}
	}
}

func killTmuxSessionBestEffort(tmuxBin, sock, session string) {
	if tmuxBin == "" || session == "" {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()
	args := []string{}
	if sock != "" {
		args = append(args, "-S", sock)
	}
	args = append(args, "kill-session", "-t", session)
	cmd := exec.CommandContext(ctx, tmuxBin, args...)
	cmd.Env = sanitizedSubprocessEnv()
	_ = cmd.Run()
}

func clampTermDim(req, fallback, defVal, maxVal uint16) uint16 {
	v := req
	if v == 0 {
		v = fallback
	}
	if v == 0 {
		v = defVal
	}
	if v < 1 {
		return 1
	}
	if v > maxVal {
		return maxVal
	}
	return v
}

func dialAndUpgradeTtydWS(ctx context.Context, sockPath string, cols, rows uint16) (net.Conn, *bufio.Reader, error) {
	dialDeadline := time.Now().Add(ttydStartupTimeout)
	if dl, ok := ctx.Deadline(); ok && dl.Before(dialDeadline) {
		dialDeadline = dl
	}
	var (
		conn net.Conn
		err  error
	)
	for {
		if ctx.Err() != nil {
			return nil, nil, ctx.Err()
		}
		if time.Now().After(dialDeadline) {
			if err != nil {
				return nil, nil, err
			}
			return nil, nil, errors.New("timed out waiting for ttyd unix socket")
		}
		var d net.Dialer
		dCtx, cancel := context.WithTimeout(ctx, 200*time.Millisecond)
		conn, err = d.DialContext(dCtx, "unix", sockPath)
		cancel()
		if err == nil {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}

	br, err := upgradeTtydWSConn(conn, sockPath, cols, rows)
	if err != nil {
		_ = conn.Close()
		return nil, nil, err
	}
	return conn, br, nil
}

// upgradeTtydWSConn performs RFC 6455 GET /ws with subprotocol "tty" over an
// already-connected ttyd Unix domain socket and sends ttyd's initial resize/auth JSON frame.
func upgradeTtydWSConn(conn net.Conn, _ string, cols, rows uint16) (*bufio.Reader, error) {
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return nil, err
	}
	wsKey := base64.StdEncoding.EncodeToString(nonce[:])
	sum := sha1.Sum([]byte(wsKey + ttydWSGUID))
	wantAccept := base64.StdEncoding.EncodeToString(sum[:])

	req := fmt.Sprintf(
		"GET /ws HTTP/1.1\r\nHost: localhost\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: %s\r\nSec-WebSocket-Protocol: tty\r\n\r\n",
		wsKey,
	)
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := io.WriteString(conn, req); err != nil {
		return nil, err
	}
	br := bufio.NewReaderSize(conn, 32*1024)
	tp := textproto.NewReader(br)
	statusLine, err := tp.ReadLine()
	if err != nil {
		return nil, err
	}
	if !strings.HasPrefix(statusLine, "HTTP/1.1 101 ") {
		return nil, fmt.Errorf("unexpected ttyd upgrade status: %s", statusLine)
	}
	hdrs, err := tp.ReadMIMEHeader()
	if err != nil {
		return nil, err
	}
	h := http.Header(hdrs)
	if h.Get("Sec-WebSocket-Accept") != wantAccept {
		return nil, errors.New("ttyd Sec-WebSocket-Accept mismatch")
	}
	if protoHdr := strings.TrimSpace(h.Get("Sec-WebSocket-Protocol")); protoHdr != "" && !strings.EqualFold(protoHdr, "tty") {
		return nil, fmt.Errorf("unexpected ttyd subprotocol %q", protoHdr)
	}

	initJSON, _ := json.Marshal(struct {
		AuthToken string `json:"AuthToken"`
		Columns   uint16 `json:"columns"`
		Rows      uint16 `json:"rows"`
	}{AuthToken: "", Columns: cols, Rows: rows})
	if err := writeMaskedWSFrame(conn, 0x2, initJSON); err != nil {
		return nil, err
	}
	_ = conn.SetDeadline(time.Time{})
	return br, nil
}

func (s *ttydInteractiveStream) readLoop() {
	defer func() {
		_ = s.Close()
		close(s.frames)
	}()
	var fragOp byte
	var inFrag bool
	var fragBuf []byte
	for {
		op, fin, chunk, err := readUnmaskedWSFrame(s.br)
		if err != nil {
			s.pushClose("ttyd session closed")
			return
		}
		if op >= 0x8 {
			switch op {
			case 0x9: // Ping -> Pong
				s.writeMu.Lock()
				_ = writeMaskedWSFrame(s.conn, 0xA, chunk)
				s.writeMu.Unlock()
			case 0x8: // Close
				s.pushClose("ttyd exited")
				return
			}
			continue
		}
		var payload []byte
		if !fin {
			if op != 0x0 {
				fragOp = op
				inFrag = true
			}
			if len(fragBuf)+len(chunk) > ttydMaxFrameSize {
				s.pushClose("ttyd frame overflow")
				return
			}
			fragBuf = append(fragBuf, chunk...)
			continue
		}
		if inFrag {
			if len(fragBuf)+len(chunk) > ttydMaxFrameSize {
				s.pushClose("ttyd frame overflow")
				return
			}
			fragBuf = append(fragBuf, chunk...)
			op = fragOp
			payload = fragBuf
			inFrag = false
			fragOp = 0
			fragBuf = nil
		} else {
			_ = op
			payload = chunk
		}
		if len(payload) == 0 {
			continue
		}
		switch payload[0] {
		case '0':
			data := payload[1:]
			if len(data) == 0 {
				continue
			}
			s.emitData(data)
		case '1', '2':
			// Window title / prefs frames are metadata; ignored for raw terminal byte stream.
		}
	}
}

func (s *ttydInteractiveStream) emitData(data []byte) {
	// Scrub secrets if ASCII text matches common token formats while keeping raw VT bytes intact.
	out := []byte(agentobs.RedactString(string(data)))
	const maxChunk = proto.MaxBridgeWSPayload - 256
	for len(out) > 0 {
		n := len(out)
		if n > maxChunk {
			n = maxChunk
		}
		chunk := make([]byte, n)
		copy(chunk, out[:n])
		select {
		case <-s.closedCh:
			return
		case s.frames <- agentobs.ObserveFrame{WireType: proto.WireData, Payload: chunk}:
		}
		out = out[n:]
	}
}

func (s *ttydInteractiveStream) pushClose(reason string) {
	select {
	case <-s.closedCh:
	case s.frames <- agentobs.ObserveFrame{WireType: proto.WireClose, Payload: []byte(reason)}:
	}
}

func (s *ttydInteractiveStream) NextFrame(ctx context.Context) (agentobs.ObserveFrame, error) {
	select {
	case <-ctx.Done():
		return agentobs.ObserveFrame{}, io.EOF
	case pkt, ok := <-s.frames:
		if !ok {
			return agentobs.ObserveFrame{}, io.EOF
		}
		return pkt, nil
	}
}

func (s *ttydInteractiveStream) SendCredit(uint32) error { return nil }

func closeBoundContext(closedCh <-chan struct{}, timeout time.Duration) (context.Context, context.CancelFunc) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	if closedCh == nil {
		return ctx, cancel
	}
	go func() {
		select {
		case <-closedCh:
			cancel()
		case <-ctx.Done():
		}
	}()
	return ctx, cancel
}

func sendTmuxPaneRawInput(ctx context.Context, tmuxBin, sock, paneID string, data []byte) error {
	const maxHexBytesPerCall = 512
	for off := 0; off < len(data); off += maxHexBytesPerCall {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		end := off + maxHexBytesPerCall
		if end > len(data) {
			end = len(data)
		}
		chunk := data[off:end]
		args := make([]string, 0, len(chunk)+6)
		if sock != "" {
			args = append(args, "-S", sock)
		}
		args = append(args, "send-keys", "-H", "-t", paneID)
		for _, b := range chunk {
			args = append(args, fmt.Sprintf("%02x", b))
		}
		cmd := exec.CommandContext(ctx, tmuxBin, args...)
		cmd.Env = sanitizedSubprocessEnv()
		if out, err := cmd.CombinedOutput(); err != nil {
			return fmt.Errorf("tmux send-keys -H -t %s: %w (%s)", paneID, err, string(out))
		}
	}
	return nil
}

func (s *ttydInteractiveStream) WriteInput(data []byte) error {
	if len(data) == 0 || len(data) > 64*1024 {
		return errors.New("ttyd input size out of bounds")
	}
	if s.tmuxBin != "" && s.ephemeralSession != "" && s.targetPaneID != "" {
		s.inputMu.Lock()
		defer s.inputMu.Unlock()
		select {
		case <-s.closedCh:
			return errors.New("ttyd stream closed")
		default:
		}
		opCtx, cancel := closeBoundContext(s.closedCh, 2*time.Second)
		defer cancel()
		if err := verifyEphemeralSessionIsolated(
			opCtx,
			s.tmuxBin,
			s.tmuxSocket,
			s.ephemeralSession,
			s.targetWindowID,
			s.targetPaneID,
		); err != nil {
			go func() { _ = s.Close() }()
			return err
		}
		if err := sendTmuxPaneRawInput(opCtx, s.tmuxBin, s.tmuxSocket, s.targetPaneID, data); err != nil {
			go func() { _ = s.Close() }()
			return err
		}
		return nil
	}
	payload := make([]byte, 1+len(data))
	payload[0] = '0'
	copy(payload[1:], data)
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	select {
	case <-s.closedCh:
		return errors.New("ttyd stream closed")
	default:
	}
	_ = s.conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
	return writeMaskedWSFrame(s.conn, 0x2, payload)
}

func (s *ttydInteractiveStream) Resize(cols, rows uint16) error {
	cols = clampTermDim(cols, 80, 80, 500)
	rows = clampTermDim(rows, 24, 24, 500)
	body, _ := json.Marshal(struct {
		Columns uint16 `json:"columns"`
		Rows    uint16 `json:"rows"`
	}{Columns: cols, Rows: rows})
	payload := make([]byte, 1+len(body))
	payload[0] = '1'
	copy(payload[1:], body)
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	select {
	case <-s.closedCh:
		return errors.New("ttyd stream closed")
	default:
	}
	_ = s.conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
	return writeMaskedWSFrame(s.conn, 0x2, payload)
}

func (s *ttydInteractiveStream) Close() error {
	s.closeOnce.Do(func() {
		if s.ttlTimer != nil {
			s.ttlTimer.Stop()
		}
		close(s.closedCh)
		if s.conn != nil {
			// Immediately expire any active I/O deadline so a stalled WriteInput
			// or Resize holding writeMu unblocks instead of delaying teardown.
			_ = s.conn.SetDeadline(time.Now())
			s.writeMu.Lock()
			_ = s.conn.SetWriteDeadline(time.Now().Add(50 * time.Millisecond))
			_ = writeMaskedWSFrame(s.conn, 0x8, nil)
			_ = s.conn.Close()
			s.writeMu.Unlock()
		}
		stopProcessGracefully(s.cmd)
		killTmuxSessionBestEffort(s.tmuxBin, s.tmuxSocket, s.ephemeralSession)
		if s.tmpDir != "" {
			_ = os.RemoveAll(s.tmpDir)
		}
		if s.onClose != nil {
			s.onClose()
		}
	})
	return nil
}

func stopProcessGracefully(cmd *exec.Cmd) {
	if cmd == nil || cmd.Process == nil {
		return
	}
	done := make(chan error, 1)
	go func() {
		done <- cmd.Wait()
	}()
	_ = cmd.Process.Signal(syscall.SIGTERM)
	select {
	case <-done:
	case <-time.After(300 * time.Millisecond):
		_ = cmd.Process.Kill()
		<-done
	}
}

func writeMaskedWSFrame(w io.Writer, opcode byte, payload []byte) error {
	var hdr [14]byte
	hdr[0] = 0x80 | (opcode & 0x0F)
	n := len(payload)
	idx := 2
	switch {
	case n <= 125:
		hdr[1] = 0x80 | byte(n)
	case n <= 65535:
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
	idx += 4

	frame := make([]byte, idx+n)
	copy(frame[:idx], hdr[:idx])
	for i, b := range payload {
		frame[idx+i] = b ^ mask[i%4]
	}
	_, err := w.Write(frame)
	return err
}

func readUnmaskedWSFrame(br *bufio.Reader) (op byte, fin bool, payload []byte, err error) {
	var hdr [2]byte
	if _, err = io.ReadFull(br, hdr[:]); err != nil {
		return 0, false, nil, err
	}
	fin = (hdr[0] & 0x80) != 0
	op = hdr[0] & 0x0F
	if (hdr[1] & 0x80) != 0 {
		return 0, false, nil, errors.New("unexpected masked server frame from ttyd")
	}
	var n uint64
	switch ln := hdr[1] & 0x7F; ln {
	case 126:
		var ext [2]byte
		if _, err = io.ReadFull(br, ext[:]); err != nil {
			return 0, false, nil, err
		}
		n = uint64(binary.BigEndian.Uint16(ext[:]))
	case 127:
		var ext [8]byte
		if _, err = io.ReadFull(br, ext[:]); err != nil {
			return 0, false, nil, err
		}
		n = binary.BigEndian.Uint64(ext[:])
	default:
		n = uint64(ln)
	}
	if n > ttydMaxFrameSize {
		return 0, false, nil, errors.New("ttyd frame exceeds cap")
	}
	payload = make([]byte, int(n))
	if n > 0 {
		if _, err = io.ReadFull(br, payload); err != nil {
			return 0, false, nil, err
		}
	}
	return op, fin, payload, nil
}
