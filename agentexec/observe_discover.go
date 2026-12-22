package agentexec

import (
	"bufio"
	"cmp"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/thinkseek/spawn-node/agentobs"
	"github.com/thinkseek/spawn-node/proto"
)

const (
	herdrOwnerLabel, herdrTerminalLabel, herdrWorkspaceLabel = "spawn_owner", "spawn_terminal", "spawn_workspace"
	herdrJobIDLabel                                          = "spawn_job_id"
	carrierLabelKey, controlLabelKey, tmuxSessionKey         = "spawn.carrier", "spawn.control", "spawn.tmux_session"
	herdrWireData, herdrWireCredit, herdrWireClose           = byte(0), byte(1), byte(2)
	herdrWireResize                                          = byte(3)
	herdrScreenPreviewTimeout                                = 150 * time.Millisecond
	// 0 reads the visible screen only; lines > 0 triggers herdr-core's alt-screen
	// scroll stitcher, which locks input and forces full repaints on attached viewers.
	herdrScreenPreviewReadLines = 0
)

var (
	agentRuntimeNames = []string{"claude", "codex", "gemini", "opencode", "aider", "cline", "goose", "cursor-agent", "agy", "antigravity"}
	skipProcNames     = map[string]bool{"spawn": true, "spawn-node": true, "spawn-hc": true, "herdr": true, "herdr-core": true, "tmux": true, "ps": true, "sh": true, "bash": true, "zsh": true, "grep": true, "rg": true}
	secretFlagNames   = map[string]bool{"--api-key": true, "--apikey": true, "--token": true, "--auth-token": true, "--password": true, "--secret": true, "--client-secret": true, "-h": true, "--header": true}
)

type TmuxPane struct {
	Local, Socket, PaneID, Session, SessionName, Cwd, Title, Command string
	PID                                                              uint32
	Cols, Rows                                                       uint16
	Attached                                                         int
}

type HostProcess struct {
	PID, PPID        uint32
	RSSKB            uint64
	Comm, Agent, Cwd string
	Argv             []string
}

type ObserveOptions struct {
	HerdrSocket     string
	DisableHostScan bool
	DiscoverHerdr   func() []string
	ListTmux        func(context.Context) []TmuxPane
	CaptureTmux     func(context.Context, TmuxPane) (string, error)
	SendTmuxText    func(context.Context, TmuxPane, string) error
	SendTmuxKeys    func(context.Context, TmuxPane, []string) error
	ResizeTmux      func(context.Context, TmuxPane, uint16, uint16) error
	// WriteTmuxRaw is the no-PTY fallback input path (tmux send-keys -H
	// hex bytes). The native PTY path writes directly to the PTY master.
	WriteTmuxRaw func(context.Context, TmuxPane, []byte) error
	// OpenPTY opens a native Unix PTY for the tmux attach path. Tests
	// inject a failing opener to exercise the capture-pane fallback.
	OpenPTY func(cols, rows uint16) (ptyDevice, *os.File, error)
	// TmuxBin overrides the tmux executable resolved from PATH.
	TmuxBin        string
	ListProcesses  func(context.Context) []HostProcess
	ReadClaudeTail func(string) string
	// ReadAgentTail returns recent JSONL tail for (agent, cwd). Nil uses the
	// default bounded reader (or a no-op when DisableHostScan is set).
	ReadAgentTail func(agent, cwd string) string
	// EnsureGuardian handles the "guardian.ensure" bridge RPC on demand.
	EnsureGuardian func(context.Context) (proto.GuardianBeat, error)
}

type ObserveBackend struct {
	opts     ObserveOptions
	tmuxTurn atomic.Uint64
}

func NewObserveBackend(herdrSocket string, disableHostScan bool) *ObserveBackend {
	opts := ObserveOptions{HerdrSocket: herdrSocket, DisableHostScan: disableHostScan}
	if disableHostScan {
		opts.DiscoverHerdr = func() []string { return nil }
	}
	return NewObserveBackendWithOptions(opts)
}

func NewObserveBackendWithOptions(opts ObserveOptions) *ObserveBackend {
	if opts.DiscoverHerdr == nil {
		opts.DiscoverHerdr = func() []string {
			if opts.HerdrSocket != "" {
				return []string{opts.HerdrSocket}
			}
			return DiscoverHerdrSockets(os.Environ())
		}
	}
	if opts.ListTmux == nil {
		opts.ListTmux = defaultListTmuxPanes
	}
	if opts.CaptureTmux == nil {
		opts.CaptureTmux = defaultCaptureTmuxPane
	}
	if opts.SendTmuxText == nil {
		opts.SendTmuxText = defaultSendTmuxText
	}
	if opts.SendTmuxKeys == nil {
		opts.SendTmuxKeys = defaultSendTmuxKeys
	}
	if opts.ResizeTmux == nil {
		opts.ResizeTmux = defaultResizeTmuxPane
	}
	if opts.WriteTmuxRaw == nil {
		opts.WriteTmuxRaw = defaultWriteTmuxRaw
	}
	if opts.OpenPTY == nil {
		opts.OpenPTY = openSystemPTY
	}
	if opts.ListProcesses == nil {
		opts.ListProcesses = defaultListHostProcesses
	}
	customClaudeTail := opts.ReadClaudeTail != nil
	if opts.ReadClaudeTail == nil {
		opts.ReadClaudeTail = defaultReadClaudeTail
	}
	if opts.ReadAgentTail == nil {
		switch {
		case customClaudeTail:
			opts.ReadAgentTail = defaultReadAgentTail(opts.ReadClaudeTail)
		case opts.DisableHostScan:
			opts.ReadAgentTail = func(string, string) string { return "" }
		default:
			opts.ReadAgentTail = defaultReadAgentTail(nil)
		}
	}
	return &ObserveBackend{opts: opts}
}

type herdrListItem struct {
	Address  string            `json:"address"`
	Terminal string            `json:"terminal"`
	Name     *string           `json:"name"`
	Labels   map[string]string `json:"labels"`
	Cwd      string            `json:"cwd"`
	Title    string            `json:"title"`
	Argv     []string          `json:"argv"`
	Cols     uint16            `json:"cols"`
	Rows     uint16            `json:"rows"`
	PID      *uint32           `json:"pid"`
	Alive    *bool             `json:"alive"`
	Running  *bool             `json:"running"`
	Exit     *int              `json:"exit"`
	ExitCode *int              `json:"exit_code"`
	Signal   *int              `json:"signal"`
	State    string            `json:"state"`
	Reason   *string           `json:"reason"`
	Status   *herdrOscRaw      `json:"status"`
	Turn     uint64            `json:"turn"`
	Keep     bool              `json:"keep"`
}

type herdrOscRaw struct {
	State    string `json:"state"`
	Kind     string `json:"kind"`
	Progress *uint8 `json:"progress"`
	App      string `json:"app"`
	Title    string `json:"title"`
	Msg      string `json:"msg"`
}

func (b *ObserveBackend) List(ctx context.Context) ([]proto.NodeTerminalSummary, error) {
	var procs []HostProcess
	var pIdx *procIndex
	if !b.opts.DisableHostScan {
		procs = b.opts.ListProcesses(ctx)
		pIdx = newProcIndex(procs)
	}
	herdrList, ownerPIDs := b.listHerdr(ctx, pIdx)
	out := make([]proto.NodeTerminalSummary, 0, len(herdrList))
	seen := make(map[string]bool, len(herdrList))
	addUnique := func(s proto.NodeTerminalSummary) {
		if proto.IsSafeLocalTerminal(s.Local) && !seen[s.Local] {
			seen[s.Local] = true
			out = append(out, s)
		}
	}
	for _, s := range herdrList {
		addUnique(s)
	}
	if !b.opts.DisableHostScan {
		for _, p := range b.opts.ListTmux(ctx) {
			if p.PID > 0 {
				ownerPIDs[p.PID] = true
			}
			addUnique(b.tmuxToSummary(p, pIdx))
		}
		ppid := make(map[uint32]uint32, len(procs))
		for _, p := range procs {
			ppid[p.PID] = p.PPID
		}
		for _, p := range procs {
			if !isActionableHostProcess(p) {
				continue
			}
			if p.Agent != "" && !hasOwnedAncestor(p.PID, ownerPIDs, ppid) {
				addUnique(b.procToSummary(p, fmt.Sprintf("proc-%d", p.PID), pIdx))
			}
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Local < out[j].Local })
	if len(out) > proto.MaxTerminalsPerPush {
		out = out[:proto.MaxTerminalsPerPush]
	}
	return out, nil
}

func (b *ObserveBackend) Snapshot(ctx context.Context, local string, scope proto.BridgeScope) (*proto.RemoteRawSnapshot, *proto.BridgeRpcError) {
	if !proto.IsSafeLocalTerminal(local) {
		return nil, rpcErr(400, "invalid_params", "invalid local terminal address")
	}
	if sock := b.findHerdrSocketFor(ctx, local); sock != "" {
		return b.snapshotHerdr(ctx, NewHerdrClient(sock), local, scope)
	}
	if !b.opts.DisableHostScan {
		if strings.HasPrefix(local, "tmux-") {
			for _, p := range b.opts.ListTmux(ctx) {
				if p.Local == local {
					if scope == proto.BridgeScopeSpawnManagedOnly {
						return nil, rpcErr(403, "forbidden_external", "viewer cannot inspect external tmux pane "+local)
					}
					return b.snapshotTmux(ctx, p)
				}
			}
		} else if strings.HasPrefix(local, "proc-") {
			for _, p := range b.opts.ListProcesses(ctx) {
				if isActionableHostProcess(p) && p.Agent != "" && fmt.Sprintf("proc-%d", p.PID) == local {
					if scope == proto.BridgeScopeSpawnManagedOnly {
						return nil, rpcErr(403, "forbidden_external", "viewer cannot inspect external host process "+local)
					}
					return b.snapshotProc(p), nil
				}
			}
		}
	}
	return nil, rpcErr(404, "not_found", "terminal not found: "+local)
}

func (b *ObserveBackend) Rpc(ctx context.Context, local string, scope proto.BridgeScope, cmd proto.BridgeRpcCommand) (*proto.BridgeRpcResult, *proto.BridgeRpcError) {
	if cmd.Method == "guardian.ensure" {
		return b.execGuardianEnsureRPC(ctx, local, scope)
	}
	if !proto.IsSafeLocalTerminal(local) {
		return nil, rpcErr(400, "invalid_params", "invalid local terminal address")
	}
	if strings.HasPrefix(local, "proc-") {
		if scope == proto.BridgeScopeSpawnManagedOnly {
			return nil, rpcErr(403, "forbidden_external", "viewer cannot access external terminal "+local)
		}
		return nil, rpcErr(409, "observe_only", local+" has no terminal input channel")
	}
	if strings.HasPrefix(local, "tmux-") && !b.opts.DisableHostScan {
		for _, p := range b.opts.ListTmux(ctx) {
			if p.Local == local {
				if scope == proto.BridgeScopeSpawnManagedOnly {
					return nil, rpcErr(403, "forbidden_external", "viewer cannot access external tmux pane "+local)
				}
				return b.execTmuxRPC(ctx, p, cmd)
			}
		}
		return nil, rpcErr(404, "not_found", "tmux pane not found: "+local)
	}
	c, _, rpcE := b.herdrForScoped(ctx, local, scope)
	if rpcE != nil {
		return nil, rpcE
	}
	return execHerdrRPC(ctx, c, local, cmd)
}

func (b *ObserveBackend) execGuardianEnsureRPC(ctx context.Context, local string, scope proto.BridgeScope) (*proto.BridgeRpcResult, *proto.BridgeRpcError) {
	if local != "" && local != proto.GuardianRPCLocal && !proto.IsSafeLocalTerminal(local) {
		return nil, rpcErr(400, "invalid_params", "invalid local terminal address")
	}
	switch scope {
	case proto.BridgeScopeSpawnManagedOnly, proto.BridgeScopeAll:
	case "observe_only", "observe", "readonly":
		return nil, rpcErr(403, "forbidden_readonly", "observe-only scope cannot ensure node guardian")
	default:
		return nil, rpcErr(400, "invalid_params", "invalid bridge scope for guardian.ensure")
	}
	if b.opts.EnsureGuardian == nil {
		return nil, rpcErr(409, "guardian_disabled", "node guardian is disabled on this node")
	}
	beat, err := b.opts.EnsureGuardian(ctx)
	if err != nil {
		if errors.Is(err, ErrGuardianDisabled) {
			return nil, rpcErr(409, "guardian_disabled", "node guardian is disabled on this node")
		}
		return nil, rpcErr(503, "guardian_unavailable", agentobs.RedactString(err.Error()))
	}
	if beat.TerminalLocal == "" {
		return nil, rpcErr(503, "guardian_unavailable", cmp.Or(agentobs.RedactString(beat.LastError), "node guardian returned no terminal address"))
	}
	state := cmp.Or(beat.State, proto.GuardianStateStarting)
	return &proto.BridgeRpcResult{Method: "guardian.ensure", Terminal: beat.TerminalLocal, Status: &state}, nil
}

func (b *ObserveBackend) Attach(ctx context.Context, local string, scope proto.BridgeScope, interactive bool, cols, rows uint16, emit func(byte, []byte) bool) (agentobs.BridgeAttachStream, bool, *proto.BridgeRpcError) {
	if !proto.IsSafeLocalTerminal(local) {
		return nil, false, rpcErr(400, "invalid_params", "invalid local terminal address")
	}
	// ScopeSpawnManagedOnly is the read-only viewer perspective: even for
	// spawn-managed terminals an interactive (keyboard/resize) attach is
	// refused at the node boundary with 403 forbidden_readonly.
	if interactive && scope == proto.BridgeScopeSpawnManagedOnly {
		return nil, false, rpcErr(403, "forbidden_readonly", "read-only viewer scope cannot open an interactive terminal")
	}
	if strings.HasPrefix(local, "proc-") {
		if scope == proto.BridgeScopeSpawnManagedOnly {
			return nil, false, rpcErr(403, "forbidden_external", "viewer cannot attach external process "+local)
		}
		if interactive {
			// Bare host processes are observation-only: never pretend a
			// writable channel exists or silently degrade to send-keys.
			return nil, false, rpcErr(409, "unobservable_or_readonly", local+" is a bare host process with no interactive PTY channel")
		}
		return nil, false, rpcErr(409, "observe_only", local+" has no PTY attach stream")
	}
	if strings.HasPrefix(local, "tmux-") && !b.opts.DisableHostScan {
		for _, p := range b.opts.ListTmux(ctx) {
			if p.Local == local {
				if scope == proto.BridgeScopeSpawnManagedOnly {
					return nil, false, rpcErr(403, "forbidden_external", "viewer cannot attach external tmux pane "+local)
				}
				return b.attachTmux(ctx, p, cols, rows, emit, interactive)
			}
		}
		return nil, false, rpcErr(404, "not_found", "tmux pane not found: "+local)
	}
	c, _, rpcE := b.herdrForScoped(ctx, local, scope)
	if rpcE != nil {
		return nil, false, rpcE
	}
	return openHerdrAttachStream(ctx, c.SocketPath, local, cols, rows, emit, interactive)
}

func (b *ObserveBackend) herdrForScoped(ctx context.Context, local string, scope proto.BridgeScope) (*HerdrClient, herdrListItem, *proto.BridgeRpcError) {
	sock := b.findHerdrSocketFor(ctx, local)
	if sock == "" {
		return nil, herdrListItem{}, rpcErr(404, "not_found", "terminal not found: "+local)
	}
	c := NewHerdrClient(sock)
	raw, err := c.call(ctx, "terminal.get", map[string]any{"terminal": local})
	if err != nil {
		return nil, herdrListItem{}, mapHerdrError(err)
	}
	var item herdrListItem
	if err := json.Unmarshal(raw, &item); err != nil {
		return nil, herdrListItem{}, rpcErr(502, "internal", "malformed terminal.get json")
	}
	if scope == proto.BridgeScopeSpawnManagedOnly && deriveOrigin(item.Labels).Kind != "spawn_managed" {
		return nil, herdrListItem{}, rpcErr(403, "forbidden_external", "viewer cannot access external terminal "+local)
	}
	return c, item, nil
}

func (b *ObserveBackend) listHerdr(ctx context.Context, pIdx *procIndex) ([]proto.NodeTerminalSummary, map[uint32]bool) {
	owners := map[uint32]bool{}
	var out []proto.NodeTerminalSummary
	for _, sock := range b.opts.DiscoverHerdr() {
		c := NewHerdrClient(sock)
		res, err := c.call(ctx, "terminal.list", map[string]any{"all": true})
		if err != nil {
			continue
		}
		var items []herdrListItem
		if json.Unmarshal(res, &items) != nil {
			var wrap struct {
				Terminals []herdrListItem `json:"terminals"`
			}
			_ = json.Unmarshal(res, &wrap)
			items = wrap.Terminals
		}
		for _, it := range items {
			local := cmp.Or(it.Address, it.Terminal)
			if !isLocalTerminalAddr(local) {
				continue
			}
			if it.PID != nil && *it.PID > 0 {
				owners[*it.PID] = true
			}
			summary := herdrItemToSummaryWith(local, it, pIdx, b.opts.ReadAgentTail)
			if summary.State.State == "live" && ctx.Err() == nil {
				readCtx, cancel := context.WithTimeout(ctx, herdrScreenPreviewTimeout)
				raw, err := c.ReadTerminal(readCtx, local, herdrScreenPreviewReadLines)
				cancel()
				if err == nil && raw != "" {
					summary.ScreenPreview = proto.SanitizeScreenPreview(agentobs.RedactString(stripANSI(raw)))
				}
			}
			out = append(out, summary)
		}
	}
	return out, owners
}

func (b *ObserveBackend) findHerdrSocketFor(ctx context.Context, local string) string {
	for _, sock := range b.opts.DiscoverHerdr() {
		if _, err := NewHerdrClient(sock).call(ctx, "terminal.get", map[string]any{"terminal": local}); err == nil {
			return sock
		}
	}
	return ""
}

func (b *ObserveBackend) procIdx(ctx context.Context) *procIndex {
	if b.opts.DisableHostScan {
		return nil
	}
	return newProcIndex(b.opts.ListProcesses(ctx))
}

func herdrItemToSummaryWith(local string, it herdrListItem, pIdx *procIndex, readTail func(string, string) string) proto.NodeTerminalSummary {
	alive := it.State != "finished" && it.State != "exited" && it.Signal == nil && it.Exit == nil && it.ExitCode == nil &&
		(it.Alive == nil || *it.Alive) && (it.Running == nil || *it.Running)
	exitCode := cmp.Or(it.Exit, it.ExitCode)
	var pid int
	var pidU32 uint32
	if it.PID != nil {
		pid = int(*it.PID)
		pidU32 = *it.PID
	}
	var reason string
	if it.Reason != nil {
		reason = *it.Reason
	}
	cols, rows := cmp.Or(it.Cols, 80), cmp.Or(it.Rows, 24)
	argv := redactArgv(it.Argv)
	labels := it.Labels
	if labels == nil {
		labels = map[string]string{}
	}
	agent, status, activity := deriveTerminalStatusAndActivity(statusInput{
		Alive: alive, PID: pidU32, Cwd: it.Cwd, Title: it.Title, Argv: argv,
		OSC: it.Status, Procs: pIdx, ReadAgentTail: readTail,
	})
	return proto.NodeTerminalSummary{
		Local: local, Name: it.Name, Origin: deriveOrigin(labels), State: liveStateFromFields(alive, pid, exitCode, it.Signal, reason),
		Cwd: it.Cwd, Title: it.Title, Argv: argv, Labels: labels, Cols: cols, Rows: rows,
		Agent: agent, AgentStatus: status, CurrentActivity: activity, Turn: it.Turn, Keep: it.Keep,
	}
}

func deriveOrigin(labels map[string]string) proto.TerminalOrigin {
	term := labels[herdrTerminalLabel]
	if term == "" {
		return proto.TerminalOrigin{Kind: "external"}
	}
	owner := labels[herdrOwnerLabel]
	if owner == "" && strings.TrimSpace(labels[herdrJobIDLabel]) != "" {
		owner = "spawn"
	}
	if owner == "" {
		return proto.TerminalOrigin{Kind: "external"}
	}
	var ws *string
	if v := labels[herdrWorkspaceLabel]; v != "" {
		ws = &v
	}
	return proto.TerminalOrigin{Kind: "spawn_managed", OwnerSession: owner, TerminalName: term, Workspace: ws}
}

func liveStateFromFields(alive bool, pid int, exit, signal *int, reason string) proto.TerminalLiveState {
	if alive {
		var p *uint32
		if pid > 0 {
			u := uint32(pid)
			p = &u
		}
		return proto.TerminalLiveState{State: "live", PID: p}
	}
	switch {
	case exit != nil:
		return proto.TerminalLiveState{State: "exited", Cause: &proto.ExitCause{Kind: "code", Code: exit}}
	case signal != nil:
		return proto.TerminalLiveState{State: "exited", Cause: &proto.ExitCause{Kind: "signal", Signal: signal}}
	default:
		var rPtr *string
		if reason != "" {
			rPtr = &reason
		}
		return proto.TerminalLiveState{State: "exited", Cause: &proto.ExitCause{Kind: "lost", Reason: rPtr}}
	}
}

func (b *ObserveBackend) snapshotHerdr(ctx context.Context, c *HerdrClient, local string, scope proto.BridgeScope) (*proto.RemoteRawSnapshot, *proto.BridgeRpcError) {
	_, item, rpcE := b.herdrForScoped(ctx, local, scope)
	if rpcE != nil {
		return nil, rpcE
	}
	sum := herdrItemToSummaryWith(local, item, nil, nil)
	var rawText, how, why, rawVT *string
	complete := true
	if sum.State.State == "live" {
		if readRaw, err := c.call(ctx, "terminal.read", map[string]any{"terminal": local, "lines": 0}); err == nil {
			var rr struct {
				Text, Output string
				How, Why     *string
				Complete     *bool
			}
			if json.Unmarshal(readRaw, &rr) == nil {
				txt := cmp.Or(rr.Text, rr.Output)
				if len(txt) > proto.MaxSnapshotVTBytes {
					txt = agentobs.TailUTF8(txt, proto.MaxSnapshotVTBytes)
					complete = false
				}
				rawText, how, why = &txt, rr.How, rr.Why
				if rr.Complete != nil {
					complete = complete && *rr.Complete
				}
			}
		}
		if vt := captureHerdrFirstPaint(ctx, c.SocketPath, local, sum.Cols, sum.Rows); vt != "" {
			rawVT = &vt
		}
	}
	var txtStr string
	if rawText != nil {
		txtStr = *rawText
	}
	var pidU32 uint32
	if item.PID != nil {
		pidU32 = *item.PID
	}
	agent, status, _ := deriveTerminalStatusAndActivity(statusInput{
		Alive: sum.State.State == "live", PID: pidU32, Cwd: item.Cwd, Title: item.Title,
		Argv: item.Argv, OSC: item.Status, ScreenText: txtStr, Procs: b.procIdx(ctx), ReadAgentTail: b.opts.ReadAgentTail,
	})
	var titlePtr *string
	if item.Title != "" {
		titlePtr = &item.Title
	}
	var osc *proto.BridgeOscStatus
	if item.Status != nil && item.Status.State != "" {
		osc = &proto.BridgeOscStatus{State: item.Status.State, Kind: item.Status.Kind, Progress: item.Status.Progress, App: item.Status.App, Title: item.Status.Title, Msg: item.Status.Msg}
	}
	return &proto.RemoteRawSnapshot{
		Local: local, Origin: sum.Origin, State: sum.State, Cols: sum.Cols, Rows: sum.Rows,
		Title: titlePtr, RawVT: rawVT, RawText: rawText, How: how, Complete: complete, Why: why,
		OscStatus: osc, Agent: agent, AgentStatus: status, Turn: item.Turn,
	}, nil
}

func execHerdrRPC(ctx context.Context, c *HerdrClient, local string, cmd proto.BridgeRpcCommand) (*proto.BridgeRpcResult, *proto.BridgeRpcError) {
	params := map[string]any{"terminal": local}
	callCtx, useDead := ctx, false
	var cancel context.CancelFunc
	setWait := func(ms uint64) {
		d := time.Duration(ms) * time.Millisecond
		params["timeout"] = d.Seconds()
		callCtx, cancel = context.WithTimeout(ctx, d+5*time.Second)
		useDead = true
	}
	switch cmd.Method {
	case "terminal.send":
		params["text"], params["force"] = cmd.Text, cmd.Force
		if cmd.OnlyIf != nil {
			params["if"] = *cmd.OnlyIf
		}
		if cmd.WaitTimeoutMs != nil {
			params["wait"] = true
			setWait(*cmd.WaitTimeoutMs)
		} else {
			callCtx, cancel = context.WithTimeout(ctx, 20*time.Second)
			useDead = true
		}
	case "terminal.keys":
		params["keys"] = cmd.Keys
	case "terminal.interrupt":
		if cmd.TimeoutMs != nil {
			setWait(*cmd.TimeoutMs)
		} else {
			callCtx, cancel = context.WithTimeout(ctx, 15*time.Second)
			useDead = true
		}
	case "terminal.wait":
		ms := uint64(5000)
		if cmd.TimeoutMs != nil {
			ms = *cmd.TimeoutMs
		}
		if cmd.OutputContains != nil {
			params["output"] = *cmd.OutputContains
		}
		setWait(ms)
	default:
		return nil, rpcErr(400, "invalid_params", "unsupported bridge rpc method: "+cmd.Method)
	}
	if cancel != nil {
		defer cancel()
	}
	raw, err := c.callCtx(callCtx, cmd.Method, params, useDead)
	if err != nil {
		return nil, mapHerdrError(err)
	}
	var out struct {
		Status   *string `json:"status"`
		Turn     uint64  `json:"turn"`
		Started  *bool   `json:"started"`
		Outcome  string  `json:"outcome"`
		Key      *string `json:"key"`
		Terminal string  `json:"terminal"`
		Ended    bool    `json:"ended"`
		Reason   string  `json:"reason"`
		ExitCode *int    `json:"exit_code"`
		Signal   *int    `json:"signal"`
		From     *string `json:"from"`
	}
	_ = json.Unmarshal(raw, &out)
	res := &proto.BridgeRpcResult{Method: cmd.Method}
	switch cmd.Method {
	case "terminal.send":
		res.Status, res.Turn, res.Started = out.Status, &out.Turn, out.Started
	case "terminal.keys":
		res.Status, res.Turn = out.Status, &out.Turn
	case "terminal.interrupt":
		res.Outcome, res.Key = cmp.Or(out.Outcome, "stopped"), out.Key
	case "terminal.wait":
		res.Terminal, res.Ended, res.Reason = cmp.Or(out.Terminal, local), &out.Ended, cmp.Or(out.Reason, "timeout")
		res.ExitCode, res.Signal, res.From, res.Status, res.Turn = out.ExitCode, out.Signal, out.From, out.Status, &out.Turn
	}
	return res, nil
}

type herdrAttachHandle struct {
	conn        net.Conn
	channel     uint32
	interactive bool
	mu          sync.Mutex
	closed      bool
}

// herdrWireWriteDeadline bounds a single framed write so a stalled herdr
// socket cannot block the bridge read loop indefinitely (all frame writes
// on the handle are serialized by h.mu).
const herdrWireWriteDeadline = 5 * time.Second

func (h *herdrAttachHandle) Credit(n uint32) error {
	var buf [4]byte
	binary.LittleEndian.PutUint32(buf[:], n)
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.closed {
		return net.ErrClosed
	}
	_ = h.conn.SetWriteDeadline(time.Now().Add(herdrWireWriteDeadline))
	return writeHerdrWireFrame(h.conn, h.channel, herdrWireCredit, buf[:])
}

// Write sends raw keyboard bytes as herdr WireData frames on the attach
// channel. It is a defense-in-depth guard: the bridge session only invokes
// Write for streams negotiated Mode=interactive, and dialHerdrFramed tells
// herdr-core "observe": false for those.
func (h *herdrAttachHandle) Write(data []byte) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.closed {
		return net.ErrClosed
	}
	if !h.interactive {
		return errors.New("herdr attach stream is observe-only; write refused")
	}
	if len(data) == 0 {
		return nil
	}
	if len(data) > proto.MaxBridgeInteractiveDataPayload {
		return fmt.Errorf("herdr write payload exceeds %d bytes", proto.MaxBridgeInteractiveDataPayload)
	}
	_ = h.conn.SetWriteDeadline(time.Now().Add(herdrWireWriteDeadline))
	return writeHerdrWireFrame(h.conn, h.channel, herdrWireData, data)
}

// Resize sends a 4-byte u16le cols+rows herdr WireResize frame.
func (h *herdrAttachHandle) Resize(cols, rows uint16) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.closed {
		return net.ErrClosed
	}
	if !h.interactive {
		return errors.New("herdr attach stream is observe-only; resize refused")
	}
	if !proto.ValidBridgeResizeSize(cols, rows) {
		return fmt.Errorf("invalid herdr resize geometry %dx%d", cols, rows)
	}
	var buf [4]byte
	binary.LittleEndian.PutUint16(buf[0:2], cols)
	binary.LittleEndian.PutUint16(buf[2:4], rows)
	_ = h.conn.SetWriteDeadline(time.Now().Add(herdrWireWriteDeadline))
	return writeHerdrWireFrame(h.conn, h.channel, herdrWireResize, buf[:])
}

func (h *herdrAttachHandle) Close() {
	h.mu.Lock()
	defer h.mu.Unlock()
	if !h.closed {
		h.closed = true
		_ = h.conn.SetWriteDeadline(time.Now().Add(herdrWireWriteDeadline))
		_ = writeHerdrWireFrame(h.conn, h.channel, herdrWireClose, nil)
		_ = h.conn.Close()
	}
}

func dialHerdrFramed(ctx context.Context, sock, local string, cols, rows uint16, resizeNotif, interactive bool) (net.Conn, *bufio.Reader, uint32, bool, error) {
	if err := verifySocketOwnerAndMode(sock, false); err != nil {
		return nil, nil, 0, false, socketCheckError("terminal.attach", sock, err)
	}
	conn, err := (&net.Dialer{Timeout: 3 * time.Second}).DialContext(ctx, "unix", sock)
	if err != nil {
		return nil, nil, 0, false, err
	}
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := conn.Write([]byte(`{"jsonrpc":"2.0","id":0,"method":"hello","params":{"generation":1,"framed":true}}` + "\n")); err != nil {
		_ = conn.Close()
		return nil, nil, 0, false, err
	}
	br := bufio.NewReader(conn)
	line, err := br.ReadBytes('\n')
	var hResp struct {
		Result struct{ Framed bool }
	}
	if err != nil || json.Unmarshal(line, &hResp) != nil || !hResp.Result.Framed {
		_ = conn.Close()
		return nil, nil, 0, false, cmp.Or(err, errors.New("herdr-core refused framed hello"))
	}
	reqBytes, _ := json.Marshal(map[string]any{
		"jsonrpc": "2.0", "id": 1, "method": "terminal.attach",
		"params": map[string]any{"terminal": local, "observe": !interactive, "history": 0, "cols": cols, "rows": rows, "resize_notifications": resizeNotif},
	})
	if err := writeHerdrWireFrame(conn, 0, herdrWireData, reqBytes); err != nil {
		_ = conn.Close()
		return nil, nil, 0, false, err
	}
	for {
		ch, kind, payload, err := readHerdrWireFrame(br)
		if err != nil {
			_ = conn.Close()
			return nil, nil, 0, false, err
		}
		if ch != 0 || kind != herdrWireData {
			continue
		}
		var reply struct {
			Result *struct {
				Channel             uint32 `json:"channel"`
				ResizeNotifications bool   `json:"resize_notifications"`
			} `json:"result"`
			Error *struct {
				Code    int    `json:"code"`
				Message string `json:"message"`
				Data    struct {
					Kind string `json:"kind"`
				} `json:"data"`
			} `json:"error"`
		}
		if err := json.Unmarshal(payload, &reply); err != nil || reply.Error != nil || reply.Result == nil {
			_ = conn.Close()
			if reply.Error != nil {
				return nil, nil, 0, false, &HerdrRefusedError{Method: "terminal.attach", Code: reply.Error.Code, Kind: cmp.Or(reply.Error.Data.Kind, "internal"), Message: reply.Error.Message}
			}
			return nil, nil, 0, false, cmp.Or(err, errors.New("terminal.attach missing result"))
		}
		_ = conn.SetDeadline(time.Time{})
		return conn, br, reply.Result.Channel, reply.Result.ResizeNotifications, nil
	}
}

func openHerdrAttachStream(ctx context.Context, sock, local string, cols, rows uint16, emit func(byte, []byte) bool, interactive bool) (agentobs.BridgeAttachStream, bool, *proto.BridgeRpcError) {
	conn, br, ch, rn, err := dialHerdrFramed(ctx, sock, local, cols, rows, true, interactive)
	if err != nil {
		return nil, false, mapHerdrError(err)
	}
	h := &herdrAttachHandle{conn: conn, channel: ch, interactive: interactive}
	go func() {
		defer h.Close()
		for {
			fCh, kind, payload, err := readHerdrWireFrame(br)
			if err != nil {
				emit(proto.WireClose, nil)
				return
			}
			if fCh == ch && (kind == herdrWireData || kind == herdrWireResize) && !emit(kind, payload) {
				return
			}
			if fCh == ch && kind == herdrWireClose {
				emit(proto.WireClose, payload)
				return
			}
		}
	}()
	return h, rn, nil
}

func captureHerdrFirstPaint(ctx context.Context, sock, local string, cols, rows uint16) string {
	cCtx, cancel := context.WithTimeout(ctx, 1500*time.Millisecond)
	defer cancel()
	conn, br, ch, _, err := dialHerdrFramed(cCtx, sock, local, cols, rows, false, false)
	if err != nil {
		return ""
	}
	defer func() { _ = writeHerdrWireFrame(conn, ch, herdrWireClose, nil); _ = conn.Close() }()
	var out []byte
	for len(out) < proto.MaxSnapshotVTBytes {
		dl := 800 * time.Millisecond
		if len(out) > 0 {
			dl = 60 * time.Millisecond
		}
		_ = conn.SetReadDeadline(time.Now().Add(dl))
		fCh, kind, payload, err := readHerdrWireFrame(br)
		if err != nil || (fCh == ch && kind == herdrWireClose) {
			break
		}
		if fCh == ch && kind == herdrWireData {
			out = append(out, payload[:min(len(payload), proto.MaxSnapshotVTBytes-len(out))]...)
			var cBuf [4]byte
			binary.LittleEndian.PutUint32(cBuf[:], uint32(len(payload)))
			_ = writeHerdrWireFrame(conn, ch, herdrWireCredit, cBuf[:])
			if s := string(out); strings.Contains(s, "\x1b[?9001h") || strings.Contains(s, "\x1b[?9001l") {
				break
			}
		}
	}
	return string(out)
}

func writeHerdrWireFrame(w io.Writer, channel uint32, kind byte, payload []byte) error {
	hdr := make([]byte, 9+len(payload))
	binary.LittleEndian.PutUint32(hdr[0:4], channel)
	hdr[4] = kind
	binary.LittleEndian.PutUint32(hdr[5:9], uint32(len(payload)))
	copy(hdr[9:], payload)
	_, err := w.Write(hdr)
	return err
}

func readHerdrWireFrame(r io.Reader) (uint32, byte, []byte, error) {
	var hdr [9]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return 0, 0, nil, err
	}
	n := int(binary.LittleEndian.Uint32(hdr[5:9]))
	if n > proto.MaxBridgeWSPayload {
		return 0, 0, nil, errors.New("herdr wire frame exceeds cap")
	}
	payload := make([]byte, n)
	_, err := io.ReadFull(r, payload)
	return binary.LittleEndian.Uint32(hdr[0:4]), hdr[4], payload, err
}

var tmuxSpecialKeys = map[string]string{
	"esc": "Escape", "enter": "Enter", "tab": "Tab", "backspace": "BSpace", "space": "Space",
	"delete": "DC", "insert": "IC", "home": "Home", "end": "End", "pageup": "PPage", "pagedown": "NPage",
	"up": "Up", "down": "Down", "left": "Left", "right": "Right",
	"f1": "F1", "f2": "F2", "f3": "F3", "f4": "F4", "f5": "F5", "f6": "F6",
	"f7": "F7", "f8": "F8", "f9": "F9", "f10": "F10", "f11": "F11", "f12": "F12",
}

func ptrStr(s string) *string { return &s }
func ptrBool(v bool) *bool    { return &v }

func tmuxArgs(socket string, args ...string) []string {
	if socket == "" {
		return args
	}
	out := make([]string, 0, 2+len(args))
	return append(append(out, "-S", socket), args...)
}

func defaultListTmuxPanes(ctx context.Context) []TmuxPane {
	sockDir := filepath.Join(cmp.Or(os.Getenv("TMUX_TMPDIR"), "/tmp"), fmt.Sprintf("tmux-%d", os.Getuid()))
	var panes []TmuxPane
	foundSockets := false
	if entries, err := os.ReadDir(sockDir); err == nil {
		for _, entry := range entries {
			sockPath := filepath.Join(sockDir, entry.Name())
			fi, err := os.Stat(sockPath)
			if err != nil || fi.Mode()&os.ModeSocket == 0 {
				continue
			}
			foundSockets = true
			prefix := "tmux-" + entry.Name() + "-p"
			if entry.Name() == "default" {
				prefix = "tmux-p"
			}
			panes = append(panes, listTmuxSocketPanes(ctx, sockPath, prefix)...)
		}
	}
	if !foundSockets {
		return listTmuxSocketPanes(ctx, "", "tmux-p")
	}
	return panes
}

func listTmuxSocketPanes(ctx context.Context, socket, localPrefix string) []TmuxPane {
	cCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	const format = "#{pane_id}\t#{session_name}:#{window_index}.#{pane_index}\t#{pane_pid}\t#{pane_current_path}\t#{pane_title}\t#{pane_width}\t#{pane_height}\t#{pane_current_command}\t#{session_attached}\t#{session_name}"
	out, err := exec.CommandContext(cCtx, "tmux", tmuxArgs(socket, "list-panes", "-a", "-F", format)...).Output()
	if err != nil {
		return nil
	}
	var panes []TmuxPane
	for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		f := strings.Split(line, "\t")
		if len(f) < 9 {
			continue
		}
		local := sanitizeLocal(localPrefix + strings.TrimPrefix(f[0], "%"))
		if !proto.IsSafeLocalTerminal(local) {
			continue
		}
		pid, _ := strconv.ParseUint(f[2], 10, 32)
		cols, _ := strconv.ParseUint(f[5], 10, 16)
		rows, _ := strconv.ParseUint(f[6], 10, 16)
		attached, _ := strconv.Atoi(strings.TrimSpace(f[8]))
		sessionName := ""
		if len(f) >= 10 {
			sessionName = f[9]
		}
		panes = append(panes, TmuxPane{
			Local: local, Socket: socket, PaneID: f[0], Session: f[1], SessionName: sessionName, PID: uint32(pid),
			Cwd: f[3], Title: f[4], Cols: uint16(max(1, cols)), Rows: uint16(max(1, rows)),
			Command: f[7], Attached: attached,
		})
	}
	return panes
}

func defaultCaptureTmuxPane(ctx context.Context, p TmuxPane) (string, error) {
	cCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	out, err := exec.CommandContext(cCtx, "tmux", tmuxArgs(p.Socket, "capture-pane", "-p", "-e", "-t", p.PaneID)...).Output()
	return string(out), err
}

func defaultSendTmuxText(ctx context.Context, p TmuxPane, text string) error {
	cCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	if text != "" {
		if out, err := exec.CommandContext(cCtx, "tmux", tmuxArgs(p.Socket, "send-keys", "-t", p.PaneID, "-l", "--", text)...).CombinedOutput(); err != nil {
			return fmt.Errorf("tmux send-keys text: %w: %s", err, strings.TrimSpace(string(out)))
		}
	}
	if out, err := exec.CommandContext(cCtx, "tmux", tmuxArgs(p.Socket, "send-keys", "-t", p.PaneID, "Enter")...).CombinedOutput(); err != nil {
		return fmt.Errorf("tmux send-keys Enter: %w: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}

func herdrKeyToTmux(spec string) (string, bool, error) {
	if strings.TrimSpace(spec) == "" || strings.ContainsAny(spec, " \t\r\n") {
		return "", false, fmt.Errorf("invalid key spec %q", spec)
	}
	parts := strings.Split(spec, "+")
	var ctrl, alt, shift bool
	for _, mod := range parts[:len(parts)-1] {
		switch strings.ToLower(mod) {
		case "ctrl":
			if ctrl {
				return "", false, fmt.Errorf("duplicate ctrl modifier in %q", spec)
			}
			ctrl = true
		case "alt":
			if alt {
				return "", false, fmt.Errorf("duplicate alt modifier in %q", spec)
			}
			alt = true
		case "shift":
			if shift {
				return "", false, fmt.Errorf("duplicate shift modifier in %q", spec)
			}
			shift = true
		default:
			return "", false, fmt.Errorf("unsupported modifier %q in %q", mod, spec)
		}
	}
	base := parts[len(parts)-1]
	lower := strings.ToLower(base)
	prefix := ""
	if ctrl {
		prefix += "C-"
	}
	if alt {
		prefix += "M-"
	}
	if special, ok := tmuxSpecialKeys[lower]; ok {
		if special == "Tab" && shift && !ctrl && !alt {
			return "BTab", false, nil
		}
		if shift {
			prefix += "S-"
		}
		return prefix + special, false, nil
	}
	if len(base) == 1 && base[0] >= 0x21 && base[0] <= 0x7e {
		if !ctrl && !alt && !shift {
			return base, true, nil
		}
		if !ctrl && !alt && shift && base[0] >= 'a' && base[0] <= 'z' {
			return strings.ToUpper(base), true, nil
		}
		if shift {
			prefix += "S-"
		}
		return prefix + base, false, nil
	}
	return "", false, fmt.Errorf("unsupported key spec %q", spec)
}

func defaultSendTmuxKeys(ctx context.Context, p TmuxPane, keys []string) error {
	cCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	for _, spec := range keys {
		k, lit, err := herdrKeyToTmux(spec)
		if err != nil {
			return err
		}
		var args []string
		if lit {
			args = tmuxArgs(p.Socket, "send-keys", "-t", p.PaneID, "-l", "--", k)
		} else {
			args = tmuxArgs(p.Socket, "send-keys", "-t", p.PaneID, "--", k)
		}
		if out, err := exec.CommandContext(cCtx, "tmux", args...).CombinedOutput(); err != nil {
			return fmt.Errorf("tmux send-keys %q: %w: %s", spec, err, strings.TrimSpace(string(out)))
		}
	}
	return nil
}

func defaultResizeTmuxPane(ctx context.Context, p TmuxPane, cols, rows uint16) error {
	cCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	cStr, rStr := strconv.Itoa(int(cols)), strconv.Itoa(int(rows))
	_ = exec.CommandContext(cCtx, "tmux", tmuxArgs(p.Socket, "resize-window", "-t", p.PaneID, "-x", cStr, "-y", rStr)...).Run()
	return exec.CommandContext(cCtx, "tmux", tmuxArgs(p.Socket, "resize-pane", "-t", p.PaneID, "-x", cStr, "-y", rStr)...).Run()
}

func (b *ObserveBackend) execTmuxRPC(ctx context.Context, p TmuxPane, cmd proto.BridgeRpcCommand) (*proto.BridgeRpcResult, *proto.BridgeRpcError) {
	switch cmd.Method {
	case "terminal.send":
		var before string
		if cmd.WaitTimeoutMs != nil {
			before, _ = b.opts.CaptureTmux(ctx, p)
		}
		if err := b.opts.SendTmuxText(ctx, p, cmd.Text); err != nil {
			return nil, rpcErr(502, "tmux_error", err.Error())
		}
		turn := b.tmuxTurn.Add(1)
		if cmd.WaitTimeoutMs != nil && *cmd.WaitTimeoutMs > 0 {
			waitMs := min(*cmd.WaitTimeoutMs, uint64(15000))
			deadline := time.Now().Add(time.Duration(waitMs) * time.Millisecond)
			t := time.NewTicker(150 * time.Millisecond)
			defer t.Stop()
			for time.Now().Before(deadline) {
				select {
				case <-ctx.Done():
					return &proto.BridgeRpcResult{Method: cmd.Method, Status: ptrStr("working"), Turn: &turn, Started: ptrBool(true)}, nil
				case <-t.C:
					if cur, err := b.opts.CaptureTmux(ctx, p); err == nil && cur != before {
						return &proto.BridgeRpcResult{Method: cmd.Method, Status: ptrStr("working"), Turn: &turn, Started: ptrBool(true)}, nil
					}
				}
			}
		}
		return &proto.BridgeRpcResult{Method: cmd.Method, Status: ptrStr("working"), Turn: &turn, Started: ptrBool(true)}, nil
	case "terminal.keys":
		if len(cmd.Keys) == 0 {
			return nil, rpcErr(400, "invalid_params", "terminal.keys requires at least one key")
		}
		for _, spec := range cmd.Keys {
			if _, _, err := herdrKeyToTmux(spec); err != nil {
				return nil, rpcErr(400, "invalid_params", err.Error())
			}
		}
		if err := b.opts.SendTmuxKeys(ctx, p, cmd.Keys); err != nil {
			return nil, rpcErr(502, "tmux_error", err.Error())
		}
		turn := b.tmuxTurn.Add(1)
		return &proto.BridgeRpcResult{Method: cmd.Method, Status: ptrStr("idle"), Turn: &turn}, nil
	case "terminal.interrupt":
		if err := b.opts.SendTmuxKeys(ctx, p, []string{"ctrl+c"}); err != nil {
			return nil, rpcErr(502, "tmux_error", err.Error())
		}
		return &proto.BridgeRpcResult{Method: cmd.Method, Outcome: "stopped", Key: ptrStr("ctrl+c")}, nil
	case "terminal.wait":
		ms := uint64(5000)
		if cmd.TimeoutMs != nil {
			ms = min(*cmd.TimeoutMs, uint64(120000))
		}
		check := func() (*proto.BridgeRpcResult, bool) {
			cur, err := b.opts.CaptureTmux(ctx, p)
			turn := b.tmuxTurn.Load()
			if err != nil {
				ended := true
				return &proto.BridgeRpcResult{Method: cmd.Method, Terminal: p.Local, Ended: &ended, Reason: "exit", Turn: &turn}, true
			}
			if cmd.OutputContains != nil && strings.Contains(stripANSI(cur), *cmd.OutputContains) {
				ended := true
				return &proto.BridgeRpcResult{Method: cmd.Method, Terminal: p.Local, Ended: &ended, Reason: "output", Status: ptrStr("idle"), Turn: &turn}, true
			}
			return nil, false
		}
		if res, done := check(); done {
			return res, nil
		}
		deadline := time.Now().Add(time.Duration(ms) * time.Millisecond)
		t := time.NewTicker(150 * time.Millisecond)
		defer t.Stop()
		for time.Now().Before(deadline) {
			select {
			case <-ctx.Done():
				ended, turn := false, b.tmuxTurn.Load()
				return &proto.BridgeRpcResult{Method: cmd.Method, Terminal: p.Local, Ended: &ended, Reason: "timeout", Status: ptrStr("idle"), Turn: &turn}, nil
			case <-t.C:
				if res, done := check(); done {
					return res, nil
				}
			}
		}
		ended, turn := false, b.tmuxTurn.Load()
		return &proto.BridgeRpcResult{Method: cmd.Method, Terminal: p.Local, Ended: &ended, Reason: "timeout", Status: ptrStr("idle"), Turn: &turn}, nil
	default:
		return nil, rpcErr(400, "invalid_params", "unsupported bridge rpc method: "+cmd.Method)
	}
}

func (b *ObserveBackend) tmuxToSummary(p TmuxPane, pIdx *procIndex) proto.NodeTerminalSummary {
	title := cmp.Or(p.Title, p.Session)
	argv := slices.DeleteFunc([]string{p.Command}, func(s string) bool { return s == "" })
	agent, status, activity := deriveTerminalStatusAndActivity(statusInput{
		Alive: p.PID > 0, PID: p.PID, Cwd: p.Cwd, Title: title, Argv: argv,
		FgCommand: p.Command, Procs: pIdx, ReadAgentTail: b.opts.ReadAgentTail,
	})
	return proto.NodeTerminalSummary{
		Local: p.Local, Origin: proto.TerminalOrigin{Kind: "external"},
		State: liveStateFromFields(p.PID > 0, int(p.PID), nil, nil, ""), Cwd: p.Cwd, Title: title,
		Argv:   argv,
		Labels: map[string]string{carrierLabelKey: "tmux", tmuxSessionKey: p.Session},
		Cols:   p.Cols, Rows: p.Rows, Agent: agent, AgentStatus: status, CurrentActivity: activity,
	}
}

func (b *ObserveBackend) snapshotTmux(ctx context.Context, p TmuxPane) (*proto.RemoteRawSnapshot, *proto.BridgeRpcError) {
	vt, err := b.opts.CaptureTmux(ctx, p)
	if err != nil {
		return nil, rpcErr(404, "not_found", "tmux capture failed: "+err.Error())
	}
	if len(vt) > proto.MaxSnapshotVTBytes {
		vt = agentobs.TailUTF8(vt, proto.MaxSnapshotVTBytes)
	}
	plain, how, title := stripANSI(vt), "screen", cmp.Or(p.Title, p.Session)
	agent, status, _ := deriveTerminalStatusAndActivity(statusInput{
		Alive: p.PID > 0, PID: p.PID, Cwd: p.Cwd, Title: title,
		FgCommand: p.Command, ScreenText: plain, Procs: b.procIdx(ctx), ReadAgentTail: b.opts.ReadAgentTail,
	})
	return &proto.RemoteRawSnapshot{
		Local: p.Local, Origin: proto.TerminalOrigin{Kind: "external"},
		State: liveStateFromFields(p.PID > 0, int(p.PID), nil, nil, ""), Cols: p.Cols, Rows: p.Rows,
		Title: &title, RawVT: &vt, RawText: &plain, How: &how, Complete: true,
		Agent: agent, AgentStatus: status,
	}, nil
}

// tmuxPollingAttachStream is the degraded attach used when no native PTY can
// be opened: it keeps the historical 250 ms capture-pane refresh and routes
// interactive bytes through tmux send-keys -H. It never pretends to be a
// raw PTY.
type tmuxPollingAttachStream struct {
	cancel      context.CancelFunc
	b           *ObserveBackend
	p           TmuxPane
	interactive bool
}

func (t *tmuxPollingAttachStream) Credit(uint32) error { return nil }
func (t *tmuxPollingAttachStream) Close()              { t.cancel() }

func (t *tmuxPollingAttachStream) Write(data []byte) error {
	if !t.interactive {
		return errors.New("tmux polling attach is observe-only; write refused")
	}
	return t.b.opts.WriteTmuxRaw(context.Background(), t.p, data)
}

func (t *tmuxPollingAttachStream) Resize(cols, rows uint16) error {
	if !t.interactive {
		return errors.New("tmux polling attach is observe-only; resize refused")
	}
	if !proto.ValidBridgeResizeSize(cols, rows) {
		return fmt.Errorf("invalid tmux resize geometry %dx%d", cols, rows)
	}
	return t.b.opts.ResizeTmux(context.Background(), t.p, cols, rows)
}

func (b *ObserveBackend) tmuxPath() string {
	if b.opts.TmuxBin != "" {
		return b.opts.TmuxBin
	}
	if p, err := exec.LookPath("tmux"); err == nil && p != "" {
		return p
	}
	return "tmux"
}

// tmuxSessionName extracts the bare session name from TmuxPane. SessionName
// is populated by the real lister; Session historically carries the
// "session:window.pane" target descriptor.
func tmuxSessionName(p TmuxPane) string {
	if p.SessionName != "" {
		return p.SessionName
	}
	if name, _, ok := strings.Cut(p.Session, ":"); ok && name != "" {
		return name
	}
	return p.Session
}

// defaultWriteTmuxRaw is the no-PTY fallback input path: every raw byte is
// sent as a hexadecimal ASCII character via `tmux send-keys -H`, so control
// bytes (CR, Ctrl-C, Tab, Esc) and printable UTF-8 bytes reach the pane.
func defaultWriteTmuxRaw(ctx context.Context, p TmuxPane, data []byte) error {
	if len(data) == 0 {
		return nil
	}
	cCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	hexKeys := make([]string, 0, len(data))
	for _, c := range data {
		hexKeys = append(hexKeys, fmt.Sprintf("%02x", c))
	}
	args := append(tmuxArgs(p.Socket, "send-keys", "-H", "-t", p.PaneID), hexKeys...)
	if out, err := exec.CommandContext(cCtx, "tmux", args...).CombinedOutput(); err != nil {
		return fmt.Errorf("tmux send-keys -H raw fallback: %w: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}

func (b *ObserveBackend) attachTmux(ctx context.Context, p TmuxPane, cols, rows uint16, emit func(byte, []byte) bool, interactive bool) (agentobs.BridgeAttachStream, bool, *proto.BridgeRpcError) {
	opener := b.opts.OpenPTY
	if opener == nil {
		opener = openSystemPTY
	}
	ptyDev, slave, err := opener(cols, rows)
	if err != nil || ptyDev == nil {
		// Rare environments without /dev/ptmx (or an injected opener
		// failure): keep the capture-pane polling stream alive instead of
		// failing the whole attach.
		return b.attachTmuxPolling(ctx, p, cols, rows, emit, interactive)
	}
	return b.attachTmuxPTY(ctx, p, cols, rows, emit, interactive, ptyDev, slave)
}

func (b *ObserveBackend) attachTmuxPolling(ctx context.Context, p TmuxPane, cols, rows uint16, emit func(byte, []byte) bool, interactive bool) (agentobs.BridgeAttachStream, bool, *proto.BridgeRpcError) {
	sCtx, cancel := context.WithCancel(ctx)
	curCols, curRows := p.Cols, p.Rows
	if p.Attached == 0 && cols >= 20 && rows >= 5 && (cols != p.Cols || rows != p.Rows) {
		if err := b.opts.ResizeTmux(sCtx, p, cols, rows); err == nil {
			curCols, curRows = cols, rows
		}
	}
	last, err := b.opts.CaptureTmux(sCtx, p)
	if err != nil {
		cancel()
		return nil, false, rpcErr(404, "not_found", "tmux attach failed: "+err.Error())
	}
	var resizePayload [4]byte
	binary.LittleEndian.PutUint16(resizePayload[0:2], curCols)
	binary.LittleEndian.PutUint16(resizePayload[2:4], curRows)
	go func() {
		defer cancel()
		if !emit(proto.WireResize, resizePayload[:]) {
			return
		}
		if !emit(proto.WireData, []byte(strings.ReplaceAll(last, "\n", "\r\n"))) {
			return
		}
		t := time.NewTicker(250 * time.Millisecond)
		defer t.Stop()
		for {
			select {
			case <-sCtx.Done():
				return
			case <-t.C:
				cur, err := b.opts.CaptureTmux(sCtx, p)
				if err != nil {
					emit(proto.WireClose, nil)
					return
				}
				if cur != last {
					last = cur
					if !emit(proto.WireData, []byte("\x1b[2J\x1b[H"+strings.ReplaceAll(cur, "\n", "\r\n"))) {
						return
					}
				}
			}
		}
	}()
	return &tmuxPollingAttachStream{cancel: cancel, b: b, p: p, interactive: interactive}, true, nil
}

func defaultListHostProcesses(ctx context.Context) []HostProcess {
	cCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	out, err := exec.CommandContext(cCtx, "ps", "-eo", "pid=,ppid=,rss=,comm=,args=").Output()
	if err != nil {
		return nil
	}
	var procs []HostProcess
	for _, line := range strings.Split(string(out), "\n") {
		f := strings.Fields(line)
		if len(f) < 5 {
			continue
		}
		pid, err1 := strconv.ParseUint(f[0], 10, 32)
		ppid, err2 := strconv.ParseUint(f[1], 10, 32)
		rss, _ := strconv.ParseUint(f[2], 10, 64)
		if err1 != nil || err2 != nil || pid == 0 {
			continue
		}
		comm, argv, agent := filepath.Base(f[3]), f[4:], ""
		if !skipProcNames[strings.ToLower(comm)] {
			agent = cmp.Or(matchAgentName(comm), matchAgentName(filepath.Base(argv[0])))
			if agent == "" && (comm == "node" || comm == "bun" || strings.HasPrefix(comm, "python")) {
				for _, a := range argv[1:] {
					if a != "" && !strings.HasPrefix(a, "-") {
						agent = matchAgentName(filepath.Base(a))
						break
					}
				}
			}
		}
		cwd, _ := os.Readlink(fmt.Sprintf("/proc/%d/cwd", pid))
		procs = append(procs, HostProcess{PID: uint32(pid), PPID: uint32(ppid), RSSKB: rss, Comm: comm, Argv: redactArgv(argv), Agent: agent, Cwd: cwd})
	}
	return procs
}

// isActionableHostProcess reports whether a bare host process is a
// user-facing interactive agent that deserves a proc-* discovery entry.
// Host infrastructure and headless RPC/ACP subprocesses are filtered out:
// they have no interactive screen or PTY the viewer can act on. Applied at
// the ListProcesses consumption boundary, so both the real `ps` lister and
// injected mock listers receive the same filtering. herdr terminals and tmux
// panes never pass through this helper and are unaffected.
func isActionableHostProcess(p HostProcess) bool {
	exe := ""
	if len(p.Argv) > 0 {
		exe = p.Argv[0]
	}
	// System-ops executables (the /etc/sysop agent fleet, distro service
	// helpers under /usr/libexec, and the privileged sbin trees) are host
	// plumbing, not external agent terminals.
	switch {
	case strings.HasPrefix(exe, "/etc/sysop/"),
		strings.HasPrefix(exe, "/usr/libexec/"),
		strings.HasPrefix(exe, "/sbin/"),
		strings.HasPrefix(exe, "/usr/sbin/"):
		return false
	}
	// Headless ACP adapter: `agy acp [--gemini-dir ...]` speaks the Agent
	// Client Protocol over stdio instead of presenting an interactive TUI.
	if isAgyHostProcess(p) && hasExactArg(p.Argv, "acp") {
		return false
	}
	// Headless pipe-RPC Claude Code subprocesses driven with stream-json on
	// stdin/stdout (`--input-format stream-json`, `--output-format=...`).
	if isClaudeHostProcess(p) && hasStreamJSONFormatFlag(p.Argv) {
		return false
	}
	// Headless Codex JSON-RPC app-server, opencode background `serve` daemon,
	// AsterGate TLS proxies, and local bridge scripts have no interactive TUI.
	if matchAgentName(p.Comm) == "codex" || (exe != "" && matchAgentName(filepath.Base(exe)) == "codex") {
		if hasExactArg(p.Argv, "app-server") {
			return false
		}
	}
	if matchAgentName(p.Comm) == "opencode" || (exe != "" && matchAgentName(filepath.Base(exe)) == "opencode") {
		if hasExactArg(p.Argv, "serve") {
			return false
		}
	}
	if strings.HasPrefix(strings.ToLower(filepath.Base(exe)), "astergate-") {
		return false
	}
	for _, a := range p.Argv {
		base := strings.ToLower(filepath.Base(a))
		if strings.Contains(base, "-bridge") {
			return false
		}
	}
	return true
}

func isAgyHostProcess(p HostProcess) bool {
	if matchAgentName(p.Comm) == "agy" {
		return true
	}
	return len(p.Argv) > 0 && matchAgentName(filepath.Base(p.Argv[0])) == "agy"
}

func isClaudeHostProcess(p HostProcess) bool {
	if matchAgentName(p.Comm) == "claude" {
		return true
	}
	return len(p.Argv) > 0 && matchAgentName(filepath.Base(p.Argv[0])) == "claude"
}

func hasExactArg(argv []string, want string) bool {
	for _, a := range argv {
		if a == want {
			return true
		}
	}
	return false
}

// hasStreamJSONFormatFlag reports whether argv selects stream-json for
// --input-format or --output-format, accepting both `--flag stream-json`
// and `--flag=stream-json` spellings.
func hasStreamJSONFormatFlag(argv []string) bool {
	for i, a := range argv {
		switch a {
		case "--input-format=stream-json", "--output-format=stream-json":
			return true
		case "--input-format", "--output-format":
			if i+1 < len(argv) && argv[i+1] == "stream-json" {
				return true
			}
		}
	}
	return false
}

func (b *ObserveBackend) procToSummary(p HostProcess, local string, pIdx *procIndex) proto.NodeTerminalSummary {
	agent, status, activity := deriveTerminalStatusAndActivity(statusInput{
		Alive: true, PID: p.PID, Cwd: p.Cwd, Title: p.Agent, Argv: p.Argv,
		KnownAgent: p.Agent, Procs: pIdx, ReadAgentTail: b.opts.ReadAgentTail,
	})
	return proto.NodeTerminalSummary{
		Local: local, Origin: proto.TerminalOrigin{Kind: "external"},
		State: liveStateFromFields(true, int(p.PID), nil, nil, ""), Cwd: p.Cwd, Title: p.Agent,
		Argv: p.Argv, Labels: map[string]string{carrierLabelKey: "process", controlLabelKey: "observe_only"},
		Cols: 80, Rows: 24, Agent: agent, AgentStatus: status, CurrentActivity: activity,
	}
}

func (b *ObserveBackend) snapshotProc(p HostProcess) *proto.RemoteRawSnapshot {
	var body strings.Builder
	fmt.Fprintf(&body, "Host agent process: %s (PID %d, RSS %d KiB)\n", p.Agent, p.PID, p.RSSKB)
	if p.Cwd != "" {
		fmt.Fprintf(&body, "CWD: %s\n", p.Cwd)
	}
	if len(p.Argv) > 0 {
		fmt.Fprintf(&body, "Cmd: %s\n", strings.Join(redactArgv(p.Argv), " "))
	}
	if p.Agent == "claude" {
		if tail := b.opts.ReadClaudeTail(p.Cwd); tail != "" {
			body.WriteString("\n--- Recent output ---\n" + agentobs.RedactString(tail))
		}
	}
	_, status, _ := deriveTerminalStatusAndActivity(statusInput{
		Alive: true, PID: p.PID, Cwd: p.Cwd, Title: p.Agent, Argv: p.Argv,
		KnownAgent: p.Agent, Procs: b.procIdx(context.Background()), ReadAgentTail: b.opts.ReadAgentTail,
	})
	txt, how, agent := body.String(), "screen", p.Agent
	return &proto.RemoteRawSnapshot{
		Local: fmt.Sprintf("proc-%d", p.PID), Origin: proto.TerminalOrigin{Kind: "external"},
		State: liveStateFromFields(true, int(p.PID), nil, nil, ""), Cols: 80, Rows: 24,
		Title: &agent, RawText: &txt, How: &how, Complete: true, Agent: &agent, AgentStatus: status,
	}
}

func defaultReadClaudeTail(cwd string) string {
	return readClaudeTailMaxAge(cwd, 0)
}

func readClaudeTailMaxAge(cwd string, maxAge time.Duration) string {
	home, err := os.UserHomeDir()
	if err != nil || home == "" || cwd == "" {
		return ""
	}
	slug := strings.Map(func(r rune) rune {
		if (r >= 'A' && r <= 'Z') || (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			return r
		}
		return '-'
	}, cwd)
	dir := filepath.Join(home, ".claude", "projects", slug)
	newest, _ := newestRegularInDir(dir, func(e os.DirEntry) string {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".jsonl") {
			return ""
		}
		return filepath.Join(dir, e.Name())
	})
	return readFileTailIfFresh(newest, maxAge)
}

func hasOwnedAncestor(pid uint32, owners map[uint32]bool, ppids map[uint32]uint32) bool {
	seen := map[uint32]bool{}
	for i, cur := 0, pid; i < 64 && cur > 1 && !seen[cur]; i++ {
		if owners[cur] {
			return true
		}
		seen[cur] = true
		next, ok := ppids[cur]
		if !ok || next == cur {
			break
		}
		cur = next
	}
	return false
}

func redactArgv(argv []string) []string {
	if len(argv) == 0 {
		return []string{}
	}
	out := make([]string, len(argv))
	maskNext := false
	for i, arg := range argv {
		if maskNext {
			out[i], maskNext = "[REDACTED]", false
		} else if secretFlagNames[strings.ToLower(arg)] {
			out[i], maskNext = arg, true
		} else {
			out[i] = agentobs.RedactString(arg)
		}
	}
	return out
}

// matchAgentName returns the runtime name whose token occurs in s with strict
// ASCII word boundaries: the byte immediately before the match (when the
// match does not start at 0) and the byte immediately after it (when the
// match does not end at len(s)) must not be an ASCII alphanumeric. The
// hints are lower-cased first, so the boundary class is [a-z0-9]. This keeps
// a real `goose` binary (exact name, path segment, or hyphen-adjacent form
// such as `goose-cli`) matching while rejecting `goose` embedded inside
// `mongoosev3-agent` (preceded by `n`).
func matchAgentName(s string) string {
	lower := strings.ToLower(s)
	for _, name := range agentRuntimeNames {
		if containsBoundedToken(lower, name) {
			return name
		}
	}
	return ""
}

// containsBoundedToken reports whether token occurs in s at least once with
// non-alphanumeric (or absent) bytes on both sides. Both arguments are
// expected to be lower-cased ASCII for the agent runtime names.
func containsBoundedToken(s, token string) bool {
	for off := 0; ; {
		i := strings.Index(s[off:], token)
		if i < 0 {
			return false
		}
		start := off + i
		end := start + len(token)
		beforeOK := start == 0 || !isASCIIAlnumByte(s[start-1])
		afterOK := end == len(s) || !isASCIIAlnumByte(s[end])
		if beforeOK && afterOK {
			return true
		}
		off = start + 1
	}
}

func isASCIIAlnumByte(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= '0' && b <= '9')
}

func sanitizeLocal(s string) string {
	return strings.Map(func(r rune) rune {
		if (r >= 'A' && r <= 'Z') || (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-' || r == '_' || r == '.' {
			return r
		}
		return '_'
	}, s)
}

func stripANSI(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		if s[i] == 0x1b && i+1 < len(s) {
			if s[i+1] == '[' {
				for i += 2; i < len(s) && (s[i] < 0x40 || s[i] > 0x7e); i++ {
				}
				continue
			} else if s[i+1] == ']' {
				for i += 2; i < len(s) && s[i] != 0x07 && !(s[i] == 0x1b && i+1 < len(s) && s[i+1] == '\\'); i++ {
				}
				if i+1 < len(s) && s[i] == 0x1b {
					i++
				}
				continue
			}
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

func rpcErr(status uint16, kind, msg string) *proto.BridgeRpcError {
	return &proto.BridgeRpcError{Status: status, Kind: kind, Message: msg}
}

func mapHerdrError(err error) *proto.BridgeRpcError {
	var ref *HerdrRefusedError
	if errors.As(err, &ref) {
		switch ref.Kind {
		case "not_found":
			return rpcErr(404, "not_found", ref.Message)
		case "busy", "finished", "not_idle", "conflict":
			return rpcErr(409, ref.Kind, ref.Message)
		case "invalid_params":
			return rpcErr(400, "invalid_params", ref.Message)
		default:
			return rpcErr(502, cmp.Or(ref.Kind, "herdr_error"), ref.Message)
		}
	}
	if errors.Is(err, ErrHerdrUnavailable) {
		return rpcErr(503, "unavailable", err.Error())
	}
	return rpcErr(502, "internal", err.Error())
}
