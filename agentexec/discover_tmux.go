package agentexec

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/thinkseek/spawn-node/agentobs"
	"github.com/thinkseek/spawn-node/proto"
)

const ephemeralTtydTmuxSessionPrefix = "spawn-ttyd-"

var (
	reTmuxSessionID = regexp.MustCompile(`^\$[0-9]+$`)
	reTmuxWindowID  = regexp.MustCompile(`^@[0-9]+$`)
	reTmuxPaneID    = regexp.MustCompile(`^%[0-9]+$`)
)

type tmuxPaneTarget struct {
	Local       string
	Socket      string // empty string => default tmux server
	SessionID   string
	SessionName string
	WindowID    string
	WindowIdx   string
	WindowPanes int
	PaneID      string
	PaneIdx     string
	PanePID     int
	Cols        uint16
	Rows        uint16
	Cwd         string
	Command     string
	Title       string
	AgentName   string
	AgentStatus proto.AgentStatus
}

type tmuxDiscoverResult struct {
	Summaries  []proto.NodeTerminalSummary
	Targets    map[string]tmuxPaneTarget
	ClaimedPID map[int]struct{}
}

func resolveExternalBinary(name string) string {
	if p, err := exec.LookPath(name); err == nil && p != "" {
		return p
	}
	for _, dir := range []string{"/opt/homebrew/bin", "/usr/local/bin", "/usr/bin"} {
		cand := filepath.Join(dir, name)
		if info, err := os.Stat(cand); err == nil && !info.IsDir() && info.Mode()&0o111 != 0 {
			return cand
		}
	}
	return ""
}

func discoverTmuxPanes(
	ctx context.Context,
	procSnap *HostProcSnapshot,
	claudeSessions map[int]ClaudeSessionInfo,
	tmuxBin string,
	ttydBin string,
) tmuxDiscoverResult {
	res := tmuxDiscoverResult{
		Targets:    map[string]tmuxPaneTarget{},
		ClaimedPID: map[int]struct{}{},
	}
	if tmuxBin == "" || procSnap == nil {
		return res
	}
	sockets := collectTmuxSockets(procSnap)
	for _, sock := range sockets {
		if ctx.Err() != nil {
			break
		}
		panes, err := listTmuxPanes(ctx, tmuxBin, sock)
		if err != nil {
			continue
		}
		for _, p := range panes {
			summary, target, claimed, ok := buildTmuxSummary(sock, p, procSnap, claudeSessions, ttydBin)
			if !ok {
				continue
			}
			for pid := range claimed {
				res.ClaimedPID[pid] = struct{}{}
			}
			res.Targets[summary.Local] = target
			res.Summaries = append(res.Summaries, summary)
		}
	}
	sort.Slice(res.Summaries, func(i, j int) bool {
		return res.Summaries[i].Local < res.Summaries[j].Local
	})
	return res
}

func validateSafeTmuxSocketPath(rawPath string, uid int) (string, error) {
	clean := filepath.Clean(strings.TrimSpace(rawPath))
	if clean == "" || !filepath.IsAbs(clean) || clean == "/" {
		return "", fmt.Errorf("tmux socket path must be a non-root absolute path")
	}
	curPath := clean
	for hops := 0; hops <= 4; hops++ {
		trimmed := strings.TrimPrefix(curPath, "/")
		if trimmed == "" {
			return "", fmt.Errorf("tmux socket path cannot be /")
		}
		parts := strings.Split(trimmed, "/")
		cur := "/"
		restarted := false
		for idx, part := range parts {
			if part == "" || part == "." || part == ".." {
				return "", fmt.Errorf("invalid path component in %q", curPath)
			}
			next := filepath.Join(cur, part)
			info, err := os.Lstat(next)
			if err != nil {
				return "", err
			}
			isLast := idx == len(parts)-1
			if info.Mode()&os.ModeSymlink != 0 {
				if isLast {
					return "", fmt.Errorf("tmux socket cannot be a symlink: %s", next)
				}
				// Allow only root-owned top-level OS symlinks (e.g. macOS /tmp -> private/tmp, /var -> private/var).
				st, ok := info.Sys().(*syscall.Stat_t)
				if cur != "/" || !ok || st.Uid != 0 {
					return "", fmt.Errorf("refusing symlink ancestor in tmux socket path: %s", next)
				}
				linkTarget, err := os.Readlink(next)
				if err != nil {
					return "", err
				}
				var resolvedBase string
				if filepath.IsAbs(linkTarget) {
					resolvedBase = filepath.Clean(linkTarget)
				} else {
					resolvedBase = filepath.Clean(filepath.Join(cur, linkTarget))
				}
				tailParts := parts[idx+1:]
				curPath = filepath.Clean(filepath.Join(append([]string{resolvedBase}, tailParts...)...))
				restarted = true
				break
			}
			if isLast {
				if info.Mode()&os.ModeSocket == 0 {
					return "", fmt.Errorf("not a unix socket: %s", next)
				}
				st, ok := info.Sys().(*syscall.Stat_t)
				if !ok || int(st.Uid) != uid {
					return "", fmt.Errorf("tmux socket %s not owned by uid %d", next, uid)
				}
				return next, nil
			}
			if !info.IsDir() {
				return "", fmt.Errorf("tmux socket ancestor is not a directory: %s", next)
			}
			st, ok := info.Sys().(*syscall.Stat_t)
			if !ok {
				return "", fmt.Errorf("missing stat_t for %s", next)
			}
			if int(st.Uid) != uid && st.Uid != 0 {
				return "", fmt.Errorf("tmux socket ancestor %s owned by uid %d (expected %d or 0)", next, st.Uid, uid)
			}
			perm := info.Mode().Perm()
			if perm&0o022 != 0 {
				if st.Uid != 0 || info.Mode()&os.ModeSticky == 0 {
					return "", fmt.Errorf("tmux socket ancestor %s is group/world writable without sticky bit", next)
				}
			}
			cur = next
		}
		if !restarted {
			break
		}
	}
	return "", fmt.Errorf("too many symlinks resolving tmux socket path %q", rawPath)
}

func collectTmuxSockets(procSnap *HostProcSnapshot) []string {
	uid := os.Getuid()
	tmpDir := strings.TrimSpace(os.Getenv("TMUX_TMPDIR"))
	if tmpDir == "" {
		tmpDir = "/tmp"
	}
	defaultSockPath := filepath.Clean(filepath.Join(tmpDir, fmt.Sprintf("tmux-%d", uid), "default"))
	canonicalDefault, _ := validateSafeTmuxSocketPath(defaultSockPath, uid)

	seen := map[string]struct{}{"": {}}
	out := []string{""}

	addIfValidSocket := func(rawPath string) {
		canonical, err := validateSafeTmuxSocketPath(rawPath, uid)
		if err != nil || canonical == defaultSockPath || (canonicalDefault != "" && canonical == canonicalDefault) {
			return
		}
		if _, dup := seen[canonical]; dup {
			return
		}
		seen[canonical] = struct{}{}
		out = append(out, canonical)
	}

	// Check standard tmux socket directory without requiring shell env captures.
	tmuxDir := filepath.Join(tmpDir, fmt.Sprintf("tmux-%d", uid))
	if entries, err := os.ReadDir(tmuxDir); err == nil {
		for _, ent := range entries {
			addIfValidSocket(filepath.Join(tmuxDir, ent.Name()))
		}
	}

	// Check TMUX=<socket>,<pid>,<idx> on discovered processes.
	if procSnap != nil {
		for _, p := range procSnap.Procs {
			rawEnv := strings.TrimSpace(p.AllowEnv["TMUX"])
			if rawEnv == "" {
				continue
			}
			sockPath, _, _ := strings.Cut(rawEnv, ",")
			addIfValidSocket(sockPath)
		}
	}
	return out
}

func listTmuxPanes(ctx context.Context, tmuxBin, sock string) ([]tmuxPaneTarget, error) {
	tCtx, cancel := context.WithTimeout(ctx, 1500*time.Millisecond)
	defer cancel()

	const formatStr = "#{session_id}\t#{session_name}\t#{window_id}\t#{window_index}\t#{pane_id}\t#{pane_index}\t#{pane_pid}\t#{pane_width}\t#{pane_height}\t#{window_panes}\t#{pane_current_path}\t#{pane_current_command}\t#{pane_title}"
	args := []string{}
	if sock != "" {
		args = append(args, "-S", sock)
	}
	args = append(args, "list-panes", "-a", "-F", formatStr)

	cmd := exec.CommandContext(tCtx, tmuxBin, args...)
	cmd.Env = sanitizedSubprocessEnv()
	out, err := cmd.Output()
	if err != nil {
		return nil, err
	}
	return parseTmuxListPanes(string(out), sock), nil
}

func parseTmuxListPanes(raw, sock string) []tmuxPaneTarget {
	lines := strings.Split(raw, "\n")
	out := make([]tmuxPaneTarget, 0, len(lines))
	seenPane := make(map[string]struct{}, len(lines))
	for _, line := range lines {
		line = strings.TrimRight(line, "\r")
		if line == "" {
			continue
		}
		cols := strings.SplitN(line, "\t", 13)
		if len(cols) < 13 {
			continue
		}
		sessID := strings.TrimSpace(cols[0])
		sessName := strings.TrimSpace(cols[1])
		winID := strings.TrimSpace(cols[2])
		paneID := strings.TrimSpace(cols[4])
		if strings.HasPrefix(sessName, ephemeralTtydTmuxSessionPrefix) {
			continue
		}
		if !reTmuxSessionID.MatchString(sessID) || !reTmuxWindowID.MatchString(winID) || !reTmuxPaneID.MatchString(paneID) {
			continue
		}
		if _, dup := seenPane[paneID]; dup {
			continue
		}
		seenPane[paneID] = struct{}{}
		panePID, err := strconv.Atoi(strings.TrimSpace(cols[6]))
		if err != nil || panePID <= 1 {
			continue
		}
		w, _ := strconv.Atoi(strings.TrimSpace(cols[7]))
		h, _ := strconv.Atoi(strings.TrimSpace(cols[8]))
		if w <= 0 || w > 512 {
			w = 80
		}
		if h <= 0 || h > 256 {
			h = 24
		}
		winPanes, err := strconv.Atoi(strings.TrimSpace(cols[9]))
		if err != nil || winPanes < 1 {
			winPanes = 1
		}
		out = append(out, tmuxPaneTarget{
			Socket:      sock,
			SessionID:   sessID,
			SessionName: sessName,
			WindowID:    winID,
			WindowIdx:   strings.TrimSpace(cols[3]),
			WindowPanes: winPanes,
			PaneID:      paneID,
			PaneIdx:     strings.TrimSpace(cols[5]),
			PanePID:     panePID,
			Cols:        uint16(w),
			Rows:        uint16(h),
			Cwd:         strings.TrimSpace(cols[10]),
			Command:     strings.TrimSpace(cols[11]),
			Title:       strings.TrimSpace(cols[12]),
		})
	}
	return out
}

func tmuxLocalID(sock, paneID string) string {
	paneNum := strings.TrimPrefix(paneID, "%")
	if sock == "" {
		return "tmux-default-p" + paneNum
	}
	sum := sha256.Sum256([]byte(sock))
	return "tmux-" + hex.EncodeToString(sum[:4]) + "-p" + paneNum
}

func buildTmuxSummary(
	sock string,
	pane tmuxPaneTarget,
	procSnap *HostProcSnapshot,
	claudeSessions map[int]ClaudeSessionInfo,
	ttydBin string,
) (proto.NodeTerminalSummary, tmuxPaneTarget, map[int]struct{}, bool) {
	claimed := procSnap.DescendantPIDs(pane.PanePID)
	// Never steal Spawn/Herdr's own subprocesses.
	for pid := range claimed {
		if _, isSelf := procSnap.SelfSubtree[pid]; isSelf {
			return proto.NodeTerminalSummary{}, tmuxPaneTarget{}, nil, false
		}
	}

	var (
		matchedProc *HostProc
		agentName   string
		totalRSS    uint64
		procCount   int
		childCount  int
		claudeMeta  *ClaudeSessionInfo
	)

	// Sort claimed PIDs for deterministic selection when multiple processes live in one pane.
	pids := make([]int, 0, len(claimed))
	for pid := range claimed {
		pids = append(pids, pid)
	}
	sort.Ints(pids)
	for _, pid := range pids {
		p, ok := procSnap.Get(pid)
		if !ok {
			continue
		}
		procCount++
		if pid != pane.PanePID {
			childCount++
		}
		totalRSS += p.RSSKiB
		if cm, hasClaude := claudeSessions[pid]; hasClaude {
			cmCopy := cm
			claudeMeta = &cmCopy
			agentName = "claude"
			matchedProc = p
		}
		if matchedProc == nil {
			if ag, _, ok := ClassifyAgentProcess(*p); ok {
				agentName = ag
				matchedProc = p
			}
		}
	}
	if agentName == "" {
		if ag := MatchAgentBinary(pane.Command); ag != "" {
			agentName = ag
		}
	}
	if agentName == "" {
		return proto.NodeTerminalSummary{}, tmuxPaneTarget{}, nil, false
	}

	localID := tmuxLocalID(sock, pane.PaneID)
	pane.Local = localID
	pane.AgentName = agentName

	targetLabel := fmt.Sprintf("%s:%s.%s", pane.SessionName, pane.WindowIdx, pane.PaneIdx)
	if pane.SessionName == "" {
		targetLabel = pane.PaneID
	}
	title := pane.Title
	if title == "" {
		title = fmt.Sprintf("tmux %s (%s)", targetLabel, agentName)
	} else {
		title = fmt.Sprintf("%s [%s]", title, targetLabel)
	}
	title = sanitizeWireText(agentobs.RedactString(title))
	cwd := sanitizeWireText(agentobs.RedactString(pane.Cwd))
	if cwd == "" && matchedProc != nil {
		cwd = sanitizeWireText(agentobs.RedactString(matchedProc.Cwd))
	}

	var argv []string
	if matchedProc != nil && len(matchedProc.Argv) > 0 {
		argv = redactStringSlice(matchedProc.Argv)
	} else if pane.Command != "" {
		argv = []string{sanitizeWireText(agentobs.RedactString(pane.Command))}
	} else {
		argv = []string{agentName}
	}

	agentCopy := agentName
	livePID := uint32(pane.PanePID)
	if matchedProc != nil {
		livePID = uint32(matchedProc.PID)
	}
	status := proto.AgentStatusIdle
	var sessAttach *proto.BridgeSessionAttachment
	var sessBytes *uint64
	var sessMtime *int64
	if claudeMeta != nil {
		status = claudeMeta.AgentStatus
		sessBytes = claudeMeta.SessionBytes
		sessMtime = claudeMeta.SessionMtimeMs
		if claudeMeta.TranscriptPath != "" {
			sid := claudeMeta.SessionID
			c := claudeMeta.Cwd
			sessAttach = &proto.BridgeSessionAttachment{
				Path:            sanitizeWireText(agentobs.RedactString(claudeMeta.TranscriptPath)),
				Format:          "claude_jsonl",
				Method:          "process_env_and_cwd",
				Confidence:      "matched_metadata",
				NativeSessionID: &sid,
				Cwd:             optStringPtr(sanitizeWireText(agentobs.RedactString(c))),
			}
		}
	}
	pane.AgentStatus = status

	var sockPtr *string
	if sock != "" {
		s := sanitizeWireText(sock)
		sockPtr = &s
	}
	targetPtr := optStringPtr(sanitizeWireText(agentobs.RedactString(targetLabel)))

	var ctrl proto.BridgeAgentControlMode
	if ttydBin == "" {
		reason := "ttyd binary not found on host"
		ctrl = proto.BridgeAgentControlMode{Mode: "observe_only", Reason: &reason}
	} else if pane.WindowPanes != 1 {
		reason := "multi-pane tmux window: observe-only to prevent cross-pane input misrouting"
		ctrl = proto.BridgeAgentControlMode{Mode: "observe_only", Reason: &reason}
	} else {
		ctrl = proto.BridgeAgentControlMode{Mode: "observe_with_ttyd", TargetKind: "tmux_attach"}
	}

	activeCmd := optStringPtr(sanitizeWireText(agentobs.RedactString(pane.Command)))
	if matchedProc != nil && matchedProc.Comm != "" {
		activeCmd = optStringPtr(sanitizeWireText(agentobs.RedactString(matchedProc.Comm)))
	}

	zeroRoots := 0
	discStatus := proto.BridgeSessionDiscoveryStatus{
		Status:       "no_matching_session_file",
		ScannedRoots: &zeroRoots,
	}
	if sessAttach != nil {
		discStatus = proto.BridgeSessionDiscoveryStatus{
			Status:     "attached",
			Method:     "process_env_and_cwd",
			Confidence: "matched_metadata",
		}
	}

	summary := proto.NodeTerminalSummary{
		Local:       localID,
		Origin:      proto.BridgeTerminalOrigin{Kind: "external"},
		Carrier:     proto.BridgeAgentCarrier{Kind: "tmux_pane", Socket: sockPtr, PaneID: pane.PaneID, Target: targetPtr},
		ControlMode: ctrl,
		State:       proto.BridgeTerminalLiveState{State: "live", PID: &livePID},
		Cwd:         cwd,
		Title:       title,
		Argv:        argv,
		Labels:      map[string]string{},
		Cols:        pane.Cols,
		Rows:        pane.Rows,
		Agent:       &agentCopy,
		AgentStatus: status,
		Session:     sessAttach,
		Telemetry: &proto.BridgeTerminalTelemetry{
			ProcessCount:    procCount,
			ChildCount:      childCount,
			TotalRSSKiB:     totalRSS,
			ActiveCommand:   activeCmd,
			DiscoveryStatus: discStatus,
			SessionBytes:    sessBytes,
			SessionMtimeMs:  sessMtime,
		},
	}
	summary.Normalize()
	if err := summary.Validate(); err != nil {
		return proto.NodeTerminalSummary{}, tmuxPaneTarget{}, nil, false
	}
	return summary, pane, claimed, true
}

func captureTmuxPaneVT(ctx context.Context, tmuxBin string, target tmuxPaneTarget) (string, *proto.BridgeRpcError) {
	if tmuxBin == "" || !reTmuxPaneID.MatchString(target.PaneID) {
		return "", &proto.BridgeRpcError{Status: 503, Kind: "unavailable", Message: "tmux binary unavailable"}
	}
	cCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()

	args := []string{}
	if target.Socket != "" {
		args = append(args, "-S", target.Socket)
	}
	args = append(args, "capture-pane", "-t", target.PaneID, "-e", "-p", "-J")
	cmd := exec.CommandContext(cCtx, tmuxBin, args...)
	cmd.Env = sanitizedSubprocessEnv()
	out, err := cmd.Output()
	if err != nil {
		return "", &proto.BridgeRpcError{Status: 404, Kind: "not_found", Message: fmt.Sprintf("tmux capture-pane failed: %v", err)}
	}
	vt := normalizeLFToCRLF(sanitizeWireText(agentobs.RedactString(string(out))))
	if len(vt) > proto.MaxSnapshotVTBytes-1024 {
		vt = vt[len(vt)-(proto.MaxSnapshotVTBytes-1024):]
		vt = strings.ToValidUTF8(vt, "")
	}
	return vt, nil
}

func buildTmuxSnapshot(ctx context.Context, tmuxBin string, target tmuxPaneTarget) (*proto.RemoteRawSnapshot, *proto.BridgeRpcError) {
	vt, rpcErr := captureTmuxPaneVT(ctx, tmuxBin, target)
	if rpcErr != nil {
		return nil, rpcErr
	}
	how := "tmux_capture_pane"
	title := sanitizeWireText(agentobs.RedactString(fmt.Sprintf("%s (%s:%s.%s)", target.AgentName, target.SessionName, target.WindowIdx, target.PaneIdx)))
	ag := target.AgentName
	snap := &proto.RemoteRawSnapshot{
		Local:       target.Local,
		Origin:      proto.BridgeTerminalOrigin{Kind: "external"},
		State:       proto.BridgeTerminalLiveState{State: "live"},
		Cols:        target.Cols,
		Rows:        target.Rows,
		Title:       &title,
		RawVT:       &vt,
		How:         &how,
		Complete:    true,
		Agent:       &ag,
		AgentStatus: target.AgentStatus,
	}
	if !snapshotFitsWireBudget(snap) {
		plain := stripTrailingBlankLines(vt)
		fitted, ok := fitPlainTextSnapshotToBudget(*snap, plain)
		if !ok {
			return nil, &proto.BridgeRpcError{Status: 502, Kind: "response_too_large", Message: "tmux snapshot exceeds wire cap"}
		}
		return &fitted, nil
	}
	return snap, nil
}

// tmuxObserveStream passively polls `tmux capture-pane -e -p` and streams
// full-screen refreshes to xterm without mutating or attaching a tmux client.
type tmuxObserveStream struct {
	tmuxBin   string
	target    tmuxPaneTarget
	cols      uint16
	rows      uint16
	frames    chan agentobs.ObserveFrame
	closedCh  chan struct{}
	closeOnce sync.Once
}

func openTmuxObserveStream(ctx context.Context, tmuxBin string, target tmuxPaneTarget, cols, rows uint16) (agentobs.ObserveStream, bool, *proto.BridgeRpcError) {
	if cols == 0 {
		cols = target.Cols
	}
	if rows == 0 {
		rows = target.Rows
	}
	if cols == 0 {
		cols = 80
	}
	if rows == 0 {
		rows = 24
	}
	initialVT, rpcErr := captureTmuxPaneVT(ctx, tmuxBin, target)
	if rpcErr != nil {
		return nil, false, rpcErr
	}
	st := &tmuxObserveStream{
		tmuxBin:  tmuxBin,
		target:   target,
		cols:     cols,
		rows:     rows,
		frames:   make(chan agentobs.ObserveFrame, 16),
		closedCh: make(chan struct{}),
	}
	var sz [4]byte
	binary.LittleEndian.PutUint16(sz[0:2], cols)
	binary.LittleEndian.PutUint16(sz[2:4], rows)
	st.frames <- agentobs.ObserveFrame{WireType: proto.WireResize, Payload: sz[:]}
	st.frames <- agentobs.ObserveFrame{WireType: proto.WireData, Payload: []byte("\x1b[2J\x1b[H" + initialVT)}

	go st.pollLoop(initialVT)
	return st, false, nil
}

func (s *tmuxObserveStream) pollLoop(lastVT string) {
	ticker := time.NewTicker(500 * time.Millisecond)
	defer ticker.Stop()
	defer close(s.frames)
	for {
		select {
		case <-s.closedCh:
			return
		case <-ticker.C:
			pCtx, cancel := context.WithTimeout(context.Background(), 1500*time.Millisecond)
			vt, rpcErr := captureTmuxPaneVT(pCtx, s.tmuxBin, s.target)
			cancel()
			if rpcErr != nil {
				s.pushFrame(agentobs.ObserveFrame{WireType: proto.WireClose, Payload: []byte("tmux pane closed")})
				return
			}
			if vt == lastVT {
				continue
			}
			lastVT = vt
			payload := []byte("\x1b[2J\x1b[H" + vt)
			const maxChunk = proto.MaxBridgeWSPayload - 256
			for len(payload) > 0 {
				n := len(payload)
				if n > maxChunk {
					n = maxChunk
				}
				if !s.pushFrame(agentobs.ObserveFrame{WireType: proto.WireData, Payload: payload[:n]}) {
					return
				}
				payload = payload[n:]
			}
		}
	}
}

func (s *tmuxObserveStream) pushFrame(f agentobs.ObserveFrame) bool {
	select {
	case <-s.closedCh:
		return false
	case s.frames <- f:
		return true
	}
}

func (s *tmuxObserveStream) NextFrame(ctx context.Context) (agentobs.ObserveFrame, error) {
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

func (s *tmuxObserveStream) SendCredit(uint32) error { return nil }

func (s *tmuxObserveStream) Close() error {
	s.closeOnce.Do(func() {
		close(s.closedCh)
	})
	return nil
}

func sanitizedSubprocessEnv() []string {
	var env []string
	for _, k := range []string{"HOME", "PATH", "USER", "LOGNAME", "TMPDIR", "TMUX_TMPDIR", "LANG", "LC_ALL"} {
		if v := os.Getenv(k); v != "" {
			env = append(env, k+"="+v)
		}
	}
	env = append(env, "TERM=xterm-256color")
	return env
}

func normalizeLFToCRLF(s string) string {
	s = strings.ReplaceAll(s, "\r\n", "\n")
	return strings.ReplaceAll(s, "\n", "\r\n")
}

func stripTrailingBlankLines(s string) string {
	return strings.TrimRight(s, "\r\n \t")
}

func optStringPtr(s string) *string {
	if s == "" {
		return nil
	}
	cp := s
	return &cp
}

func redactStringSlice(in []string) []string {
	redacted := agentobs.RedactArgv(in)
	out := make([]string, len(redacted))
	for i, s := range redacted {
		out[i] = sanitizeWireText(s)
	}
	return out
}

var _ = bytes.Buffer{}
