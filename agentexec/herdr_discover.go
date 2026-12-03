package agentexec

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode/utf8"

	"github.com/thinkseek/spawn-node/agentobs"
	"github.com/thinkseek/spawn-node/proto"
)

const (
	herdrCallLimit            = 5 * time.Second
	herdrCaptureLimit         = 3 * time.Second
	herdrDefaultInterruptWait = 10 * time.Second
	herdrBareLookupTimeout    = 3 * time.Second
	maxConcurrentSocketScans  = 16
	maxWireFrameBytes         = 1024 * 1024
)

// HerdrDiscovery discovers local user-owned herdr-core UDS sockets and executes
// scoped inventory, snapshots, guarded RPCs, and passive observe streams.
type HerdrDiscovery struct {
	explicitSocket       string
	scanHostDirs         bool
	extraDirs            []string
	rpcClientTimeout     time.Duration
	listTimeout          time.Duration
	lookupTimeout        time.Duration
	callLimit            time.Duration
	defaultInterruptWait time.Duration
	mu                   sync.Mutex
	socketByTag          map[string]string
}

// NewHerdrDiscovery constructs a HerdrDiscovery rooted at explicitSocket (optional)
// plus standard $XDG_RUNTIME_DIR / /run/user/<uid> / $TMPDIR herdr-core directories.
func NewHerdrDiscovery(explicitSocket string) *HerdrDiscovery {
	return &HerdrDiscovery{
		explicitSocket: strings.TrimSpace(explicitSocket),
		scanHostDirs:   true,
		socketByTag:    map[string]string{},
	}
}

// NewHerdrDiscoveryIsolated constructs a HerdrDiscovery restricted to explicitSocket,
// HC_SOCKET, and extraDirs without scanning global host /run/user/<uid> directories (tests).
func NewHerdrDiscoveryIsolated(explicitSocket string, extraDirs ...string) *HerdrDiscovery {
	return &HerdrDiscovery{
		explicitSocket: strings.TrimSpace(explicitSocket),
		scanHostDirs:   false,
		extraDirs:      extraDirs,
		socketByTag:    map[string]string{},
	}
}

func (d *HerdrDiscovery) newClient(sock string) *HerdrClient {
	c := NewHerdrClient(sock)
	if d.rpcClientTimeout > 0 {
		c.Timeout = d.rpcClientTimeout
	}
	return c
}

func (d *HerdrDiscovery) effectiveListTimeout() time.Duration {
	if d.listTimeout > 0 {
		return d.listTimeout
	}
	return HerdrListTimeout
}

func (d *HerdrDiscovery) effectiveLookupTimeout() time.Duration {
	if d.lookupTimeout > 0 {
		return d.lookupTimeout
	}
	return herdrBareLookupTimeout
}

func (d *HerdrDiscovery) effectiveCallLimit() time.Duration {
	if d.callLimit > 0 {
		return d.callLimit
	}
	return herdrCallLimit
}

func (d *HerdrDiscovery) interruptCallBudget(cmd proto.BridgeRpcCommand) time.Duration {
	baseLimit := d.effectiveCallLimit()
	if cmd.InterruptTimeoutMs != nil {
		ms := *cmd.InterruptTimeoutMs
		if ms > 120_000 {
			ms = 120_000
		}
		return time.Duration(ms)*time.Millisecond + baseLimit
	}
	wait := herdrDefaultInterruptWait
	if d.defaultInterruptWait > 0 {
		wait = d.defaultInterruptWait
	}
	return wait + baseLimit
}

func canonicalSocketPath(sockPath string) string {
	clean := filepath.Clean(sockPath)
	parent := filepath.Dir(clean)
	if resolved, err := filepath.EvalSymlinks(parent); err == nil {
		return filepath.Join(resolved, filepath.Base(clean))
	}
	return clean
}

func socketTag(sockPath string) string {
	sum := sha256.Sum256([]byte(canonicalSocketPath(sockPath)))
	return hex.EncodeToString(sum[:6])
}

func qualifyLocal(sockPath, rawAddr string) (string, bool) {
	if !proto.IsSafeLocalTerminal(rawAddr) || strings.Contains(rawAddr, "/") {
		return "", false
	}
	qualified := "s" + socketTag(sockPath) + "--" + rawAddr
	if !proto.IsSafeLocalTerminal(qualified) {
		return "", false
	}
	return qualified, true
}

func isLowerHex12(s string) bool {
	if len(s) != 12 {
		return false
	}
	for i := 0; i < 12; i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

func parseQualifiedLocal(local string) (tag, rawAddr string, ok bool) {
	if len(local) <= 15 || local[0] != 's' || local[13:15] != "--" {
		return "", "", false
	}
	if !isLowerHex12(local[1:13]) {
		return "", "", false
	}
	raw := local[15:]
	if !proto.IsSafeLocalTerminal(raw) || strings.Contains(raw, "/") {
		return "", "", false
	}
	return local[1:13], raw, true
}

func isHolderOrTmpSocket(path string) bool {
	base := filepath.Base(path)
	if !strings.HasSuffix(base, ".sock") {
		return true
	}
	if strings.HasSuffix(base, ".tmp.sock") || strings.HasSuffix(base, ".holder.sock") {
		return true
	}
	return strings.Contains(base, ".holder.")
}

// DiscoverSockets locates verified non-symlink herdr-core UDS paths deduplicated by inode.
func (d *HerdrDiscovery) DiscoverSockets() []string {
	var raw []struct {
		path        string
		checkParent bool
	}
	if d.explicitSocket != "" {
		raw = append(raw, struct {
			path        string
			checkParent bool
		}{d.explicitSocket, false})
	}
	if hc := strings.TrimSpace(os.Getenv("HC_SOCKET")); hc != "" {
		raw = append(raw, struct {
			path        string
			checkParent bool
		}{hc, false})
	}
	for _, dir := range d.extraDirs {
		if verifyDirOwnerAndMode(dir) != nil {
			continue
		}
		if entries, err := os.ReadDir(dir); err == nil {
			for _, e := range entries {
				p := filepath.Join(dir, e.Name())
				if !isHolderOrTmpSocket(p) {
					raw = append(raw, struct {
						path        string
						checkParent bool
					}{p, true})
				}
			}
		}
	}
	if d.scanHostDirs {
		for _, p := range DiscoverHerdrSockets(os.Environ()) {
			if !isHolderOrTmpSocket(p) {
				raw = append(raw, struct {
					path        string
					checkParent bool
				}{p, false})
			}
		}
	}

	var out []string
	var seenInfo []os.FileInfo
	seenPath := map[string]bool{}
	for _, cand := range raw {
		if cand.path == "" || seenPath[cand.path] || isHolderOrTmpSocket(cand.path) {
			continue
		}
		if err := verifySocketOwnerAndMode(cand.path, cand.checkParent); err != nil {
			continue
		}
		fi, err := os.Lstat(cand.path)
		if err != nil {
			continue
		}
		dup := false
		for _, prev := range seenInfo {
			if os.SameFile(prev, fi) {
				dup = true
				break
			}
		}
		if dup {
			continue
		}
		seenPath[cand.path] = true
		seenInfo = append(seenInfo, fi)
		out = append(out, cand.path)
	}
	return out
}

// ListTerminals aggregates live and retained local terminals across all discovered herdr-core sockets.
func (d *HerdrDiscovery) ListTerminals(ctx context.Context) ([]proto.NodeTerminalSummary, error) {
	sockets := d.DiscoverSockets()
	if len(sockets) == 0 {
		d.mu.Lock()
		d.socketByTag = map[string]string{}
		d.mu.Unlock()
		return []proto.NodeTerminalSummary{}, nil
	}

	type socketScanResult struct {
		tag   string
		sock  string
		items []proto.NodeTerminalSummary
		ok    bool
	}

	results := make([]socketScanResult, len(sockets))
	sem := make(chan struct{}, maxConcurrentSocketScans)
	var wg sync.WaitGroup
	for i, sock := range sockets {
		wg.Add(1)
		go func(idx int, sock string) {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
				defer func() { <-sem }()
			case <-ctx.Done():
				return
			}
			if ctx.Err() != nil {
				return
			}
			c := d.newClient(sock)
			lCtx, cancel := context.WithTimeout(ctx, d.effectiveListTimeout())
			res, err := c.callCtx(lCtx, "terminal.list", map[string]any{"all": true}, true)
			cancel()
			if err != nil {
				return
			}
			rawItems, err := decodeTerminalListItems(res)
			if err != nil {
				return
			}
			tag := socketTag(sock)
			items := make([]proto.NodeTerminalSummary, 0, len(rawItems))
			for _, rawItem := range rawItems {
				if ctx.Err() != nil {
					break
				}
				rawAddr := rawAddressOf(rawItem)
				bridgeLocal, ok := qualifyLocal(sock, rawAddr)
				if !ok {
					continue
				}
				// If terminal.list omitted labels, query terminal.get cleanly once.
				if rawItem.Labels == nil {
					gCtx, gCancel := context.WithTimeout(ctx, 2*time.Second)
					full, gErr := getRawTerminalItem(gCtx, c, rawAddr)
					gCancel()
					if gErr == nil {
						rawItem = full
					}
				}
				summary := normalizeTerminalSummary(bridgeLocal, rawAddr, rawItem)
				if summary.Validate() != nil {
					continue
				}
				items = append(items, summary)
				if len(items) >= proto.MaxTerminalsPerPush {
					break
				}
			}
			results[idx] = socketScanResult{
				tag:   tag,
				sock:  sock,
				items: items,
				ok:    true,
			}
		}(i, sock)
	}
	wg.Wait()

	var (
		summaries []proto.NodeTerminalSummary
		newTags   = map[string]string{}
		seenLocal = map[string]bool{}
	)
	for _, res := range results {
		if !res.ok {
			continue
		}
		if _, exists := newTags[res.tag]; !exists {
			newTags[res.tag] = res.sock
		}
		for _, summary := range res.items {
			if seenLocal[summary.Local] {
				continue
			}
			seenLocal[summary.Local] = true
			summaries = append(summaries, summary)
			if len(summaries) >= proto.MaxTerminalsPerPush {
				break
			}
		}
		if len(summaries) >= proto.MaxTerminalsPerPush {
			break
		}
	}

	d.mu.Lock()
	d.socketByTag = newTags
	d.mu.Unlock()
	if summaries == nil {
		summaries = []proto.NodeTerminalSummary{}
	}
	return summaries, nil
}

// Snapshot captures styled VT (live terminals) or plain text (exited / non-framed fallback) under scope.
func (d *HerdrDiscovery) Snapshot(ctx context.Context, local string, scope proto.BridgeScope) (*proto.RemoteRawSnapshot, *proto.BridgeRpcError) {
	if !proto.IsSafeLocalTerminal(local) || !scope.Valid() {
		return nil, &proto.BridgeRpcError{Status: 400, Kind: "invalid_params", Message: "invalid terminal snapshot request"}
	}
	sock, rawAddr, rawItem, rpcErr := d.resolveAndAuthorize(ctx, local, scope)
	if rpcErr != nil {
		return nil, rpcErr
	}
	origin := originFromLabels(rawItem.Labels)
	state, isLive := liveStateFromRaw(rawItem)
	cols, rows := colsRowsFromRaw(rawItem)
	oscStatus := parseOscStatus(rawItem.Status)

	var titlePtr *string
	if rawItem.Title != "" && !strings.ContainsRune(rawItem.Title, 0) {
		t := rawItem.Title
		titlePtr = &t
	}
	agentName := detectAgent(rawItem.PID, rawItem.Argv, oscStatus)
	var agentPtr *string
	if agentName != "" {
		agentPtr = &agentName
	}

	base := proto.RemoteRawSnapshot{
		Local:       local,
		Origin:      origin,
		State:       state,
		Cols:        cols,
		Rows:        rows,
		Title:       titlePtr,
		OscStatus:   oscStatus,
		Agent:       agentPtr,
		AgentStatus: agentStatusFromOsc(oscStatus),
		Turn:        rawItem.Turn,
	}

	if isLive {
		vtCtx, vtCancel := context.WithTimeout(ctx, herdrCaptureLimit)
		rawVT, _ := captureStyledVT(vtCtx, sock, rawAddr, cols, rows)
		vtCancel()
		if rawVT != nil {
			cand := base
			cand.RawVT = rawVT
			cand.Complete = true
			if cand.Validate() == nil && snapshotFitsWireBudget(&cand) {
				return &cand, nil
			}
		}
	}

	c := d.newClient(sock)
	rCtx, rCancel := context.WithTimeout(ctx, herdrCaptureLimit)
	res, err := c.callCtx(rCtx, "terminal.read", map[string]any{"terminal": rawAddr, "lines": 0}, true)
	rCancel()
	if err != nil {
		return nil, mapHerdrRPCError(err)
	}
	var rr struct {
		Text     string `json:"text"`
		Output   string `json:"output"`
		How      string `json:"how"`
		Complete *bool  `json:"complete"`
		Why      string `json:"why"`
	}
	_ = json.Unmarshal(res, &rr)
	txt := rr.Text
	if txt == "" {
		txt = rr.Output
	}
	txt = strings.ToValidUTF8(txt, "")
	if rr.How != "" {
		rawHow := rr.How
		base.How = &rawHow
	}
	if rr.Complete != nil {
		base.Complete = *rr.Complete
	} else {
		base.Complete = true
	}
	if rr.Why != "" {
		w := rr.Why
		base.Why = &w
	}

	cand := base
	cand.RawText = &txt
	if len(txt) <= proto.MaxSnapshotVTBytes && cand.Validate() == nil && snapshotFitsWireBudget(&cand) {
		return &cand, nil
	}
	bounded, ok := fitPlainTextSnapshotToBudget(base, txt)
	if !ok {
		return nil, &proto.BridgeRpcError{Status: 502, Kind: "snapshot_too_large", Message: "encoded snapshot exceeds 256 KiB wire limit"}
	}
	return &bounded, nil
}

// ExecuteRPC enforces scope and translates one allowlisted float-free BridgeRpcCommand into local herdr-core UDS calls.
func (d *HerdrDiscovery) ExecuteRPC(ctx context.Context, local string, scope proto.BridgeScope, cmd proto.BridgeRpcCommand) (*proto.BridgeRpcResult, *proto.BridgeRpcError) {
	if !proto.IsSafeLocalTerminal(local) || !scope.Valid() || cmd.Validate() != nil {
		return nil, &proto.BridgeRpcError{Status: 400, Kind: "invalid_params", Message: "invalid rpc parameters"}
	}
	sock, rawAddr, rawItem, rpcErr := d.resolveAndAuthorize(ctx, local, scope)
	if rpcErr != nil {
		return nil, rpcErr
	}
	c := d.newClient(sock)

	switch cmd.Method {
	case "terminal.send":
		params := map[string]any{
			"terminal": rawAddr,
			"text":     cmd.Text,
			"force":    cmd.Force,
		}
		if cmd.OnlyIf != nil {
			params["if"] = *cmd.OnlyIf
		}
		callTimeout := d.effectiveCallLimit()
		if cmd.WaitTimeoutMs != nil {
			ms := *cmd.WaitTimeoutMs
			if ms > 120_000 {
				ms = 120_000
			}
			params["wait"] = true
			params["timeout"] = float64(ms) / 1000.0
			callTimeout = time.Duration(ms)*time.Millisecond + d.effectiveCallLimit()
		}
		rCtx, cancel := context.WithTimeout(ctx, callTimeout)
		res, err := c.callCtx(rCtx, "terminal.send", params, true)
		cancel()
		if err != nil {
			return nil, mapHerdrRPCError(err)
		}
		var out struct {
			Status  *string `json:"status"`
			Turn    uint64  `json:"turn"`
			Started *bool   `json:"started"`
		}
		if err := json.Unmarshal(res, &out); err != nil {
			return nil, &proto.BridgeRpcError{Status: 502, Kind: "internal", Message: "decode terminal.send"}
		}
		return &proto.BridgeRpcResult{
			Method:  "terminal.send",
			Status:  out.Status,
			Turn:    out.Turn,
			Started: out.Started,
		}, nil

	case "terminal.keys":
		rCtx, cancel := context.WithTimeout(ctx, d.effectiveCallLimit())
		res, err := c.callCtx(rCtx, "terminal.keys", map[string]any{
			"terminal": rawAddr,
			"keys":     cmd.Keys,
		}, true)
		cancel()
		if err != nil {
			return nil, mapHerdrRPCError(err)
		}
		var out struct {
			Status *string `json:"status"`
			Turn   uint64  `json:"turn"`
		}
		if err := json.Unmarshal(res, &out); err != nil {
			return nil, &proto.BridgeRpcError{Status: 502, Kind: "internal", Message: "decode terminal.keys"}
		}
		return &proto.BridgeRpcResult{
			Method: "terminal.keys",
			Status: out.Status,
			Turn:   out.Turn,
		}, nil

	case "terminal.interrupt":
		params := map[string]any{"terminal": rawAddr}
		callTimeout := d.interruptCallBudget(cmd)
		if cmd.InterruptTimeoutMs != nil {
			ms := *cmd.InterruptTimeoutMs
			if ms > 120_000 {
				ms = 120_000
			}
			params["timeout"] = float64(ms) / 1000.0
		}
		rCtx, cancel := context.WithTimeout(ctx, callTimeout)
		res, err := c.callCtx(rCtx, "terminal.interrupt", params, true)
		cancel()
		if err != nil {
			return nil, mapHerdrRPCError(err)
		}
		var out struct {
			Outcome string  `json:"outcome"`
			Key     *string `json:"key"`
		}
		if err := json.Unmarshal(res, &out); err != nil {
			return nil, &proto.BridgeRpcError{Status: 502, Kind: "internal", Message: "decode terminal.interrupt"}
		}
		return &proto.BridgeRpcResult{
			Method:  "terminal.interrupt",
			Outcome: out.Outcome,
			Key:     out.Key,
		}, nil

	case "terminal.wait":
		// Fast-path: check if after_turn already settled and process is non-working/exited.
		if cmd.AfterTurn != nil && cmd.OutputContains == nil {
			osc := parseOscStatus(rawItem.Status)
			statusWord := agentStatusWord(osc)
			state, isLive := liveStateFromRaw(rawItem)
			if !isLive {
				var exitCode, signal *int32
				if state.Cause != nil {
					exitCode = state.Cause.Code
					signal = state.Cause.Signal
				}
				return &proto.BridgeRpcResult{
					Method:   "terminal.wait",
					Terminal: local,
					Ended:    true,
					Reason:   "exit",
					ExitCode: exitCode,
					Signal:   signal,
					Status:   statusWord,
					Turn:     rawItem.Turn,
				}, nil
			}
			if rawItem.Turn > *cmd.AfterTurn && (statusWord == nil || *statusWord != "working") {
				return &proto.BridgeRpcResult{
					Method:   "terminal.wait",
					Terminal: local,
					Ended:    true,
					Reason:   "status",
					Status:   statusWord,
					Turn:     rawItem.Turn,
				}, nil
			}
		}

		ms := cmd.WaitMs
		if ms > 120_000 {
			ms = 120_000
		}
		params := map[string]any{
			"terminal": rawAddr,
			"timeout":  float64(ms) / 1000.0,
		}
		if cmd.OutputContains != nil {
			params["output"] = *cmd.OutputContains
		}
		rCtx, cancel := context.WithTimeout(ctx, time.Duration(ms)*time.Millisecond+d.effectiveCallLimit())
		res, err := c.callCtx(rCtx, "terminal.wait", params, true)
		cancel()
		if err != nil {
			return nil, mapHerdrRPCError(err)
		}
		var out struct {
			Terminal string  `json:"terminal"`
			Ended    bool    `json:"ended"`
			Reason   string  `json:"reason"`
			ExitCode *int32  `json:"exit_code"`
			Signal   *int32  `json:"signal"`
			From     *string `json:"from"`
			Status   *string `json:"status"`
			Turn     uint64  `json:"turn"`
		}
		if err := json.Unmarshal(res, &out); err != nil {
			return nil, &proto.BridgeRpcError{Status: 502, Kind: "internal", Message: "decode terminal.wait"}
		}
		if out.Reason == "" {
			out.Reason = "unknown"
		}
		return &proto.BridgeRpcResult{
			Method:   "terminal.wait",
			Terminal: local,
			Ended:    out.Ended,
			Reason:   out.Reason,
			ExitCode: out.ExitCode,
			Signal:   out.Signal,
			From:     out.From,
			Status:   out.Status,
			Turn:     out.Turn,
		}, nil
	default:
		return nil, &proto.BridgeRpcError{Status: 400, Kind: "invalid_params", Message: "unsupported rpc method"}
	}
}

// OpenObserveAttach opens a framed passive `terminal.attach(observe: true)` channel on the owning herdr-core UDS.
func (d *HerdrDiscovery) OpenObserveAttach(
	ctx context.Context,
	local string,
	scope proto.BridgeScope,
	cols, rows uint16,
) (agentobs.ObserveStream, bool, *proto.BridgeRpcError) {
	if !proto.IsSafeLocalTerminal(local) || !scope.Valid() {
		return nil, false, &proto.BridgeRpcError{Status: 400, Kind: "invalid_params", Message: "invalid attach parameters"}
	}
	sock, rawAddr, _, rpcErr := d.resolveAndAuthorize(ctx, local, scope)
	if rpcErr != nil {
		return nil, false, rpcErr
	}
	if cols == 0 {
		cols = 80
	}
	if rows == 0 {
		rows = 24
	}
	conn, br, ch, resizeNotify, rpcErr := openFramedAttachConn(ctx, sock, rawAddr, cols, rows, true)
	if rpcErr != nil {
		return nil, false, rpcErr
	}
	return &herdrObserveStream{
		conn:    conn,
		br:      br,
		channel: ch,
	}, resizeNotify, nil
}

type herdrObserveStream struct {
	conn      net.Conn
	br        *bufio.Reader
	channel   uint32
	writeMu   sync.Mutex
	closeOnce sync.Once
}

func (s *herdrObserveStream) NextFrame(ctx context.Context) (agentobs.ObserveFrame, error) {
	done := make(chan struct{})
	defer close(done)
	go func() {
		select {
		case <-ctx.Done():
			_ = s.conn.SetReadDeadline(time.Now())
		case <-done:
		}
	}()
	for {
		ch, wt, pl, err := readHerdrWireFrame(s.br)
		if err != nil {
			return agentobs.ObserveFrame{}, err
		}
		if ch != s.channel {
			continue
		}
		return agentobs.ObserveFrame{WireType: wt, Payload: pl}, nil
	}
}

func (s *herdrObserveStream) SendCredit(bytes uint32) error {
	pkt := proto.EncodeHerdrWireFrame(s.channel, proto.WireCredit, uint32LE(bytes))
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	_ = s.conn.SetWriteDeadline(time.Now().Add(3 * time.Second))
	defer s.conn.SetWriteDeadline(time.Time{})
	_, err := s.conn.Write(pkt)
	return err
}

func (s *herdrObserveStream) Close() error {
	var err error
	s.closeOnce.Do(func() {
		pkt := proto.EncodeHerdrWireFrame(s.channel, proto.WireClose, nil)
		s.writeMu.Lock()
		_ = s.conn.SetWriteDeadline(time.Now().Add(200 * time.Millisecond))
		_, _ = s.conn.Write(pkt)
		s.writeMu.Unlock()
		err = s.conn.Close()
	})
	return err
}

func authorizeOrigin(item rawTerminalItem, scope proto.BridgeScope) *proto.BridgeRpcError {
	origin := originFromLabels(item.Labels)
	if scope == proto.BridgeScopeSpawnManagedOnly && origin.Kind != "spawn_managed" {
		return &proto.BridgeRpcError{
			Status:  403,
			Kind:    "forbidden_external",
			Message: "external terminal requires full owner access",
		}
	}
	return nil
}

func (d *HerdrDiscovery) resolveAndAuthorize(
	ctx context.Context,
	local string,
	scope proto.BridgeScope,
) (string, string, rawTerminalItem, *proto.BridgeRpcError) {
	if tag, rawAddr, ok := parseQualifiedLocal(local); ok {
		var sock string
		for _, cand := range d.DiscoverSockets() {
			if socketTag(cand) == tag {
				sock = cand
				break
			}
		}
		if sock == "" {
			d.mu.Lock()
			cached := d.socketByTag[tag]
			d.mu.Unlock()
			if cached != "" && verifySocketOwnerAndMode(cached, false) == nil && socketTag(cached) == tag {
				sock = cached
			}
		}
		if sock == "" {
			return "", "", rawTerminalItem{}, &proto.BridgeRpcError{
				Status:  404,
				Kind:    "not_found",
				Message: fmt.Sprintf("terminal %q not found", local),
			}
		}
		c := d.newClient(sock)
		gCtx, cancel := context.WithTimeout(ctx, d.effectiveLookupTimeout())
		item, err := getRawTerminalItem(gCtx, c, rawAddr)
		cancel()
		if err != nil {
			return "", "", rawTerminalItem{}, mapHerdrRPCError(err)
		}
		d.mu.Lock()
		d.socketByTag[tag] = sock
		d.mu.Unlock()
		if rpcErr := authorizeOrigin(item, scope); rpcErr != nil {
			return "", "", rawTerminalItem{}, rpcErr
		}
		return sock, rawAddr, item, nil
	}

	sockets := d.DiscoverSockets()
	if len(sockets) == 0 {
		return "", "", rawTerminalItem{}, &proto.BridgeRpcError{
			Status:  503,
			Kind:    "unavailable",
			Message: "no local herdr-core socket available on node",
		}
	}
	type sockMatch struct {
		sock string
		item rawTerminalItem
	}
	var (
		matches           []sockMatch
		firstReachableErr *proto.BridgeRpcError
		reachable         bool
		inconclusive      int
	)
	for _, sock := range sockets {
		c := d.newClient(sock)
		gCtx, cancel := context.WithTimeout(ctx, d.effectiveLookupTimeout())
		item, err := getRawTerminalItem(gCtx, c, local)
		cancel()
		if err == nil {
			matches = append(matches, sockMatch{sock: sock, item: item})
			continue
		}
		if IsNotFound(err) {
			reachable = true
			continue
		}
		inconclusive++
		if !errors.Is(err, ErrHerdrUnavailable) {
			reachable = true
			if firstReachableErr == nil {
				firstReachableErr = mapHerdrRPCError(err)
			}
		}
	}
	if len(matches) > 1 {
		return "", "", rawTerminalItem{}, &proto.BridgeRpcError{
			Status:  409,
			Kind:    "ambiguous_address",
			Message: fmt.Sprintf("terminal %q exists on multiple herdr-core sockets; use socket-qualified address", local),
		}
	}
	if len(matches) == 1 {
		if inconclusive > 0 {
			return "", "", rawTerminalItem{}, &proto.BridgeRpcError{
				Status:  409,
				Kind:    "ambiguous_address",
				Message: fmt.Sprintf("terminal %q ownership is uncertain because %d other herdr-core socket(s) could not confirm absence; use socket-qualified address", local, inconclusive),
			}
		}
		if rpcErr := authorizeOrigin(matches[0].item, scope); rpcErr != nil {
			return "", "", rawTerminalItem{}, rpcErr
		}
		return matches[0].sock, local, matches[0].item, nil
	}
	if firstReachableErr != nil {
		return "", "", rawTerminalItem{}, firstReachableErr
	}
	if !reachable {
		return "", "", rawTerminalItem{}, &proto.BridgeRpcError{
			Status:  503,
			Kind:    "unavailable",
			Message: "herdr-core unreachable on node",
		}
	}
	return "", "", rawTerminalItem{}, &proto.BridgeRpcError{
		Status:  404,
		Kind:    "not_found",
		Message: fmt.Sprintf("terminal %q not found", local),
	}
}

type rawTerminalSize struct {
	Cols uint16 `json:"cols"`
	Rows uint16 `json:"rows"`
}

type rawTerminalItem struct {
	Address  string            `json:"address"`
	Terminal string            `json:"terminal"`
	Name     string            `json:"name"`
	Labels   map[string]string `json:"labels"`
	Alive    *bool             `json:"alive"`
	Running  *bool             `json:"running"`
	State    string            `json:"state"`
	Exit     *int32            `json:"exit"`
	ExitCode *int32            `json:"exit_code"`
	Signal   *int32            `json:"signal"`
	Reason   string            `json:"reason"`
	PID      int               `json:"pid"`
	Cwd      string            `json:"cwd"`
	Title    string            `json:"title"`
	Argv     []string          `json:"argv"`
	Cols     uint16            `json:"cols"`
	Rows     uint16            `json:"rows"`
	Size     *rawTerminalSize  `json:"size"`
	Turn     uint64            `json:"turn"`
	Keep     bool              `json:"keep"`
	Status   json.RawMessage   `json:"status"`
}

func decodeTerminalListItems(res json.RawMessage) ([]rawTerminalItem, error) {
	var items []json.RawMessage
	if err := json.Unmarshal(res, &items); err != nil {
		var wrap struct {
			Terminals []json.RawMessage `json:"terminals"`
		}
		if err2 := json.Unmarshal(res, &wrap); err2 != nil {
			return nil, err
		}
		items = wrap.Terminals
	}
	out := make([]rawTerminalItem, 0, len(items))
	for _, raw := range items {
		var s string
		if json.Unmarshal(raw, &s) == nil && s != "" {
			out = append(out, rawTerminalItem{Address: s})
			continue
		}
		var item rawTerminalItem
		if json.Unmarshal(raw, &item) == nil {
			out = append(out, item)
		}
	}
	return out, nil
}

func getRawTerminalItem(ctx context.Context, c *HerdrClient, addr string) (rawTerminalItem, error) {
	res, err := c.callCtx(ctx, "terminal.get", map[string]any{"terminal": addr}, true)
	if err != nil {
		return rawTerminalItem{}, err
	}
	var item rawTerminalItem
	if err := json.Unmarshal(res, &item); err != nil {
		return rawTerminalItem{}, err
	}
	return item, nil
}

func rawAddressOf(item rawTerminalItem) string {
	if item.Address != "" {
		return item.Address
	}
	if item.Terminal != "" {
		return item.Terminal
	}
	return item.Name
}

func originFromLabels(labels map[string]string) proto.BridgeTerminalOrigin {
	owner := labels["spawn_owner"]
	term := labels["spawn_terminal"]
	if owner != "" && term != "" {
		var wsPtr *string
		if ws := labels["spawn_workspace"]; ws != "" && !strings.ContainsRune(ws, 0) {
			wsPtr = &ws
		}
		return proto.BridgeTerminalOrigin{
			Kind:         "spawn_managed",
			OwnerSession: owner,
			TerminalName: term,
			Workspace:    wsPtr,
		}
	}
	return proto.BridgeTerminalOrigin{Kind: "external"}
}

func liveStateFromRaw(item rawTerminalItem) (proto.BridgeTerminalLiveState, bool) {
	code := item.Exit
	if code == nil {
		code = item.ExitCode
	}
	ended := item.State == "finished" || item.Signal != nil || code != nil ||
		(item.Alive != nil && !*item.Alive) || (item.Running != nil && !*item.Running)
	if !ended {
		var pidPtr *uint32
		if item.PID > 0 {
			p := uint32(item.PID)
			pidPtr = &p
		}
		return proto.BridgeTerminalLiveState{State: "live", PID: pidPtr}, true
	}
	var cause proto.BridgeExitCause
	switch {
	case code != nil:
		c := *code
		cause = proto.BridgeExitCause{Kind: "code", Code: &c}
	case item.Signal != nil:
		sig := *item.Signal
		cause = proto.BridgeExitCause{Kind: "signal", Signal: &sig}
	default:
		var reasonPtr *string
		if item.Reason != "" {
			r := item.Reason
			reasonPtr = &r
		}
		cause = proto.BridgeExitCause{Kind: "lost", Reason: reasonPtr}
	}
	return proto.BridgeTerminalLiveState{State: "exited", Cause: &cause}, false
}

func colsRowsFromRaw(item rawTerminalItem) (uint16, uint16) {
	cols, rows := item.Cols, item.Rows
	if cols == 0 && item.Size != nil {
		cols = item.Size.Cols
	}
	if rows == 0 && item.Size != nil {
		rows = item.Size.Rows
	}
	if cols == 0 {
		cols = 80
	}
	if rows == 0 {
		rows = 24
	}
	return cols, rows
}

func parseOscStatus(raw json.RawMessage) *proto.BridgeOscStatus {
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" || trimmed == "null" {
		return nil
	}
	var obj struct {
		State    string  `json:"state"`
		Kind     *string `json:"kind"`
		Progress *uint8  `json:"progress"`
		App      string  `json:"app"`
		Title    string  `json:"title"`
		Msg      string  `json:"msg"`
	}
	if err := json.Unmarshal(raw, &obj); err != nil || obj.State == "" {
		return nil
	}
	if obj.Progress != nil && *obj.Progress > 100 {
		obj.Progress = nil
	}
	return &proto.BridgeOscStatus{
		State:    obj.State,
		Kind:     obj.Kind,
		Progress: obj.Progress,
		App:      obj.App,
		Title:    obj.Title,
		Msg:      obj.Msg,
	}
}

func agentStatusFromOsc(osc *proto.BridgeOscStatus) proto.AgentStatus {
	if osc == nil {
		return proto.AgentStatusUnknown
	}
	switch strings.ToLower(strings.TrimSpace(osc.State)) {
	case "idle", "done":
		return proto.AgentStatusIdle
	case "working":
		return proto.AgentStatusWorking
	case "blocked":
		return proto.AgentStatusBlocked
	default:
		return proto.AgentStatusUnknown
	}
}

func agentStatusWord(osc *proto.BridgeOscStatus) *string {
	if osc == nil || osc.State == "" {
		return nil
	}
	w := string(agentStatusFromOsc(osc))
	return &w
}

func detectAgent(pid int, argv []string, osc *proto.BridgeOscStatus) string {
	if osc != nil && osc.App != "" {
		return osc.App
	}
	if runtime.GOOS == "linux" && pid > 1 {
		if b, err := os.ReadFile(filepath.Join("/proc", strconv.Itoa(pid), "cmdline")); err == nil && len(b) > 0 {
			for _, part := range strings.Split(string(b), "\x00") {
				if name := matchKnownAgentArg(part); name != "" {
					return name
				}
			}
		}
	}
	for _, a := range argv {
		if name := matchKnownAgentArg(a); name != "" {
			return name
		}
	}
	return ""
}

func matchKnownAgentArg(arg string) string {
	base := strings.ToLower(filepath.Base(strings.TrimSpace(arg)))
	switch base {
	case "claude":
		return "claude"
	case "codex":
		return "codex"
	case "agy", "antigravity":
		return "agy"
	case "gemini":
		return "gemini"
	case "opencode":
		return "opencode"
	case "aider":
		return "aider"
	}
	return ""
}

func normalizeTerminalSummary(bridgeLocal, rawAddr string, item rawTerminalItem) proto.NodeTerminalSummary {
	origin := originFromLabels(item.Labels)
	state, _ := liveStateFromRaw(item)
	cols, rows := colsRowsFromRaw(item)
	osc := parseOscStatus(item.Status)
	var namePtr *string
	if item.Name != "" && !strings.ContainsRune(item.Name, 0) {
		n := item.Name
		namePtr = &n
	} else if rawAddr != "" && !strings.ContainsRune(rawAddr, 0) {
		r := rawAddr
		namePtr = &r
	}
	agentName := detectAgent(item.PID, item.Argv, osc)
	var agentPtr *string
	if agentName != "" {
		agentPtr = &agentName
	}
	out := proto.NodeTerminalSummary{
		Local:       bridgeLocal,
		Name:        namePtr,
		Origin:      origin,
		State:       state,
		Cwd:         item.Cwd,
		Title:       item.Title,
		Argv:        item.Argv,
		Labels:      item.Labels,
		Cols:        cols,
		Rows:        rows,
		Agent:       agentPtr,
		AgentStatus: agentStatusFromOsc(osc),
		Turn:        item.Turn,
		Keep:        item.Keep,
	}
	out.Normalize()
	return out
}

func snapshotFitsWireBudget(snap *proto.RemoteRawSnapshot) bool {
	if snap == nil {
		return false
	}
	_, err := (&proto.BridgeFrame{
		Kind: "snapshot_resp",
		SnapshotResp: &proto.BridgeSnapshotResponse{
			ID:       strings.Repeat("x", proto.MaxStreamIDLen),
			Snapshot: snap,
		},
	}).Encode()
	return err == nil
}

func fitPlainTextSnapshotToBudget(base proto.RemoteRawSnapshot, txt string) (proto.RemoteRawSnapshot, bool) {
	why := "snapshot truncated to fit 256 KiB wire budget"
	cand := base
	cand.RawVT = nil
	cand.Complete = false
	cand.Why = &why

	ends := make([]int, 0, len(txt)+1)
	ends = append(ends, 0)
	for i := range txt {
		if i > 0 {
			ends = append(ends, i)
		}
	}
	ends = append(ends, len(txt))
	_ = utf8.RuneCountInString

	lo, hi := 0, len(ends)-1
	var best string
	found := false
	for lo <= hi {
		mid := lo + (hi-lo)/2
		prefix := txt[:ends[mid]]
		if len(prefix) > proto.MaxSnapshotVTBytes {
			hi = mid - 1
			continue
		}
		cand.RawText = &prefix
		if cand.Validate() == nil && snapshotFitsWireBudget(&cand) {
			best = prefix
			found = true
			lo = mid + 1
		} else {
			hi = mid - 1
		}
	}
	if !found {
		return proto.RemoteRawSnapshot{}, false
	}
	cand.RawText = &best
	return cand, true
}

func captureStyledVT(ctx context.Context, sock, local string, cols, rows uint16) (*string, error) {
	conn, br, ch, _, rpcErr := openFramedAttachConn(ctx, sock, local, cols, rows, false)
	if rpcErr != nil {
		return nil, errors.New(rpcErr.Message)
	}
	defer func() {
		pkt := proto.EncodeHerdrWireFrame(ch, proto.WireClose, nil)
		_ = conn.SetWriteDeadline(time.Now().Add(200 * time.Millisecond))
		_, _ = conn.Write(pkt)
		_ = conn.Close()
	}()

	var vt []byte
	for {
		if ctx.Err() != nil {
			break
		}
		if deadline, ok := ctx.Deadline(); ok {
			_ = conn.SetReadDeadline(deadline)
		}
		frameCh, wt, payload, err := readHerdrWireFrame(br)
		if err != nil {
			break
		}
		if frameCh != ch {
			continue
		}
		switch wt {
		case proto.WireData:
			take := len(payload)
			if remain := proto.MaxSnapshotVTBytes - len(vt); take > remain {
				take = remain
			}
			vt = append(vt, payload[:take]...)
			credit := proto.EncodeHerdrWireFrame(ch, proto.WireCredit, uint32LE(uint32(len(payload))))
			_ = conn.SetWriteDeadline(time.Now().Add(time.Second))
			_, _ = conn.Write(credit)
			if strings.Contains(string(vt), "\x1b[?9001h") ||
				strings.Contains(string(vt), "\x1b[?9001l") ||
				len(vt) >= proto.MaxSnapshotVTBytes {
				s := string(vt)
				return &s, nil
			}
		case proto.WireClose:
			if len(vt) == 0 {
				return nil, nil
			}
			s := string(vt)
			return &s, nil
		}
	}
	if len(vt) == 0 {
		return nil, nil
	}
	s := string(vt)
	return &s, nil
}

func openFramedAttachConn(
	ctx context.Context,
	sock, local string,
	cols, rows uint16,
	resizeNotifications bool,
) (net.Conn, *bufio.Reader, uint32, bool, *proto.BridgeRpcError) {
	var dialer net.Dialer
	conn, err := dialer.DialContext(ctx, "unix", sock)
	if err != nil {
		return nil, nil, 0, false, &proto.BridgeRpcError{
			Status:  503,
			Kind:    "unavailable",
			Message: fmt.Sprintf("herdr-core terminal.attach connect: %v", err),
		}
	}
	fail := func(rerr *proto.BridgeRpcError) (net.Conn, *bufio.Reader, uint32, bool, *proto.BridgeRpcError) {
		_ = conn.Close()
		return nil, nil, 0, false, rerr
	}

	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	} else {
		_ = conn.SetDeadline(time.Now().Add(herdrCallLimit))
	}

	helloReq := `{"jsonrpc":"2.0","id":0,"method":"hello","params":{"generation":1,"framed":true}}` + "\n"
	if _, err := io.WriteString(conn, helloReq); err != nil {
		return fail(&proto.BridgeRpcError{Status: 503, Kind: "unavailable", Message: fmt.Sprintf("herdr hello write: %v", err)})
	}
	br := bufio.NewReaderSize(conn, 64*1024)
	helloLine, err := br.ReadBytes('\n')
	if err != nil {
		return fail(&proto.BridgeRpcError{Status: 503, Kind: "unavailable", Message: fmt.Sprintf("herdr hello read: %v", err)})
	}
	var helloResp struct {
		Error *struct {
			Message string `json:"message"`
		} `json:"error"`
		Result struct {
			Framed bool `json:"framed"`
		} `json:"result"`
	}
	if err := json.Unmarshal(helloLine, &helloResp); err != nil || helloResp.Error != nil || !helloResp.Result.Framed {
		return fail(&proto.BridgeRpcError{Status: 503, Kind: "needs_framed", Message: "herdr-core rejected framed hello"})
	}

	attachParams := map[string]any{
		"terminal": local,
		"observe":  true,
		"history":  0,
		"cols":     cols,
		"rows":     rows,
	}
	if resizeNotifications {
		attachParams["resize_notifications"] = true
	}
	reqBytes, _ := json.Marshal(map[string]any{
		"jsonrpc": "2.0",
		"id":      1,
		"method":  "terminal.attach",
		"params":  attachParams,
	})
	if _, err := conn.Write(proto.EncodeHerdrWireFrame(0, proto.WireData, reqBytes)); err != nil {
		return fail(&proto.BridgeRpcError{Status: 503, Kind: "unavailable", Message: fmt.Sprintf("herdr terminal.attach write: %v", err)})
	}

	for {
		ch, wt, pl, err := readHerdrWireFrame(br)
		if err != nil {
			return fail(&proto.BridgeRpcError{Status: 503, Kind: "unavailable", Message: fmt.Sprintf("herdr terminal.attach reply: %v", err)})
		}
		if ch != 0 || wt != proto.WireData {
			continue
		}
		var reply struct {
			Error *struct {
				Message string `json:"message"`
				Data    *struct {
					Kind string `json:"kind"`
				} `json:"data"`
			} `json:"error"`
			Result *struct {
				Channel             uint32 `json:"channel"`
				ResizeNotifications bool   `json:"resize_notifications"`
			} `json:"result"`
		}
		if err := json.Unmarshal(pl, &reply); err != nil {
			return fail(&proto.BridgeRpcError{Status: 502, Kind: "internal", Message: "invalid herdr attach reply"})
		}
		if reply.Error != nil {
			kind := "internal"
			if reply.Error.Data != nil && reply.Error.Data.Kind != "" {
				kind = reply.Error.Data.Kind
			}
			return fail(mapHerdrKindToError(kind, reply.Error.Message))
		}
		if reply.Result == nil || reply.Result.Channel == 0 {
			return fail(&proto.BridgeRpcError{Status: 502, Kind: "internal", Message: "herdr attach missing channel"})
		}
		_ = conn.SetDeadline(time.Time{})
		return conn, br, reply.Result.Channel, reply.Result.ResizeNotifications, nil
	}
}

func readHerdrWireFrame(br *bufio.Reader) (uint32, byte, []byte, error) {
	var hdr [9]byte
	if _, err := io.ReadFull(br, hdr[:]); err != nil {
		return 0, 0, nil, err
	}
	ch := binary.LittleEndian.Uint32(hdr[0:4])
	wt := hdr[4]
	length := binary.LittleEndian.Uint32(hdr[5:9])
	if length > maxWireFrameBytes {
		return 0, 0, nil, fmt.Errorf("herdr wire frame too large: %d", length)
	}
	pl := make([]byte, int(length))
	if _, err := io.ReadFull(br, pl); err != nil {
		return 0, 0, nil, err
	}
	return ch, wt, pl, nil
}

func uint32LE(v uint32) []byte {
	var b [4]byte
	binary.LittleEndian.PutUint32(b[:], v)
	return b[:]
}

func mapHerdrKindToError(kind, msg string) *proto.BridgeRpcError {
	status := uint16(502)
	switch kind {
	case "invalid_params":
		status = 400
	case "forbidden_external":
		status = 403
	case "not_found":
		status = 404
	case "finished":
		status = 410
	case "guard_mismatch", "busy", "unobservable_selection":
		status = 409
	case "timed_out":
		status = 504
	case "unavailable", "needs_framed":
		status = 503
	}
	if msg == "" {
		msg = kind
	}
	return &proto.BridgeRpcError{Status: status, Kind: kind, Message: msg}
}

func mapHerdrRPCError(err error) *proto.BridgeRpcError {
	var ref *HerdrRefusedError
	if errors.As(err, &ref) {
		return mapHerdrKindToError(ref.Kind, ref.Message)
	}
	if errors.Is(err, ErrHerdrUnavailable) || errors.Is(err, syscall.ECONNREFUSED) {
		return &proto.BridgeRpcError{Status: 503, Kind: "unavailable", Message: err.Error()}
	}
	return &proto.BridgeRpcError{Status: 502, Kind: "internal", Message: err.Error()}
}
