package agentexec

import (
	"bufio"
	"cmp"
	"context"
	"errors"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/thinkseek/spawn-node/agentbackend"
	"github.com/thinkseek/spawn-node/agentobs"
	"github.com/thinkseek/spawn-node/proto"
	"github.com/thinkseek/spawn-node/result"
)

// pipeStream is an engineStream backed by two os.Pipe pairs: r reads the
// engine's stdout, w writes the driver's JSON-RPC to the engine's stdin.
type pipeStream struct {
	r, w *os.File
}

func (p *pipeStream) Read(b []byte) (int, error)  { return p.r.Read(b) }
func (p *pipeStream) Write(b []byte) (int, error) { return p.w.Write(b) }
func (p *pipeStream) Close() error {
	_ = p.w.Close()
	return p.r.Close()
}

// CloseWrite signals EOF on the engine's stdin while keeping stdout open.
func (p *pipeStream) CloseWrite() error { return p.w.Close() }

func (p *pipeStream) SetReadDeadline(t time.Time) error  { return p.r.SetReadDeadline(t) }
func (p *pipeStream) SetWriteDeadline(t time.Time) error { return p.w.SetWriteDeadline(t) }

type jobRuntime struct {
	dir string
	id  string
	mcp *net.UnixListener

	ctx    context.Context
	cancel context.CancelFunc
	// done is closed once the structured session goroutine has fully stopped.
	done chan struct{}

	failed bool // read after done is closed
}

// readScreen reads the herdr PTY screen for human-interactive r2 jobs.
// Direct structured jobs never reach this path (their own attempt loop
// supervises the pipe), so there is no structured fallback to skip.
func (j *Job) readScreen(addr string) (string, error) {
	return j.client.ReadTerminal(j.ctx, addr, 0)
}

// prepareStructured creates the private runtime directory and MCP listener
// and rewrites the engine argv for structured driving. It does not start
// the driver: the direct-pipe attempt spawns the child and then runs the
// session over its pipes.
func (j *Job) prepareStructured(l *Launch) error {
	dir, err := os.MkdirTemp(l.Dir, "runtime-")
	if err != nil {
		return err
	}
	ctx, cancel := context.WithCancel(j.ctx)
	r := &jobRuntime{dir: dir, id: j.in.SessionID, ctx: ctx, cancel: cancel}
	j.r2.runtime = r
	l.Runtime = dir
	mcp, err := listenJob(dir)
	if err != nil {
		cancel()
		return err
	}
	r.mcp = mcp
	bin := l.Engine[0]
	switch j.in.DriverKind {
	case "claude_stream":
		a := l.Engine
		if !j.r2.unattended {
			a = append(a, "-p")
		}
		server := object{"command": l.Self, "args": []string{"agent-mcp", dir}}
		l.Engine = append(a, "--input-format", "stream-json", "--output-format", "stream-json", "--verbose", "--include-partial-messages", "--replay-user-messages", "--strict-mcp-config", "--mcp-config", string(raw(object{"mcpServers": object{"spawn": server}})))
	case "codex_appserver":
		l.Engine = []string{bin, "app-server"}
	case "acp":
		l.Engine = []string{bin, "acp"}
		if j.r2.unattended {
			l.Engine = append(l.Engine, "--dangerously-skip-permissions")
		}
	}
	return nil
}

// structuredSummary builds the published inventory summary for a direct
// structured session (strictly conforming to Rust NodeTerminalSummary).
func (j *Job) structuredSummary(pid int) proto.NodeTerminalSummary {
	agent := j.in.Engine
	var pidPtr *uint32
	if pid > 0 {
		u := uint32(pid)
		pidPtr = &u
	}
	labels := map[string]string{
		"spawn_job_id":    j.g.JobID,
		"spawn_job_epoch": strconv.FormatUint(j.g.LeaseEpoch, 10),
		"spawn_launch":    j.launch,
		"spawn_owner":     j.in.SessionID,
		"spawn_terminal":  j.localTerm,
		"spawn_engine":    j.in.Engine,
	}
	if j.e.cfg.NodeID != "" {
		labels["spawn_node_id"] = j.e.cfg.NodeID
	}
	return proto.NodeTerminalSummary{
		Local:            j.localTerm,
		Origin:           proto.TerminalOrigin{Kind: "spawn_managed", OwnerSession: j.in.SessionID, TerminalName: j.localTerm},
		State:            proto.TerminalLiveState{State: "live", PID: pidPtr},
		Cwd:              j.workDir,
		Argv:             []string{},
		Labels:           labels,
		Cols:             80,
		Rows:             24,
		Agent:            &agent,
		AgentStatus:      "working",
		AgentPhase:       "working",
		StructuredDriver: true,
		DriverKind:       j.in.DriverKind,
	}
}

// startStructuredSession opens the TurnSession, drives the wire codec over
// stream and bridges MCP/commands/events. It returns r.done, closed when the
// whole session has stopped; r.failed is meaningful only after it closes.
// d is created and owned by the attempt loop so its Steer/FollowUp can be
// used for the pre-deadline wrap-up prompt.
func (j *Job) startStructuredSession(stream engineStream, pid int, r *jobRuntime, d *streamDriver) <-chan struct{} {
	r.done = make(chan struct{})
	go func() {
		defer close(r.done)
		defer stream.Close()
		ctx := r.ctx
		context.AfterFunc(ctx, func() { r.mcp.Close() })

		s, err := j.e.cfg.Bridge.OpenTurnSession(r.id, j.launch, j.in.DriverKind, j.structuredSummary(pid))
		if err != nil {
			j.appendLog(err.Error())
			r.failed = true
			return
		}
		defer s.Close()
		if err := s.WaitReady(ctx); err != nil {
			j.appendLog("structured session not ready: " + err.Error())
			r.failed = true
			return
		}
		var wireLog *os.File
		if j.r2 != nil && j.r2.dir != "" && j.e.cfg.RawArchiver != nil && j.e.cfg.RawArchiver.Enabled() {
			if wf, werr := os.OpenFile(filepath.Join(j.r2.dir, rawWireLogFile), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600); werr == nil {
				wireLog = wf
			}
		}
		spec := Spec{
			Stream:     stream,
			RawWireLog: wireLog,
			slot:       j.engineSlot,
			onSession:  j.bindNativeSession,
			Kind:       j.in.DriverKind,
			Prompt:     j.in.InitialPrompt,
			Model:      j.in.Model,
			Self:       j.r2Self(),
			Runtime:    r.dir,
			OneShot:    j.r2.unattended,
			Cwd:        cmp.Or(j.r2.snapshotDir, filepath.Join(ScratchDir(j.r2.dir, j.r2.ask.Tier), "ws")),
		}
		if err := d.Start(ctx, spec); err != nil {
			if wireLog != nil {
				_ = wireLog.Close()
			}
			j.appendLog(err.Error())
			r.failed = true
			return
		}
		defer d.Close()
		defer j.engineSlot(d.ctx, false) // cancelled jobs still settle against their original charge
		go serveMCP(ctx, r.mcp, d.tools(s.Call))
		go forwardCommands(ctx, s, d)
		for e := range d.Events() {
			switch e.Item.Kind {
			case "blocked":
				s.SetPhase(string(agentbackend.PhaseWaitingApproval), cmp.Or(e.Item.Text, "等待确认"))
			case "failed":
				j.appendLog(e.Item.Text)
				r.failed = true
				ph := agentbackend.PhaseError
				if isRateLimitText(e.Item.Text) {
					ph = agentbackend.PhaseRateLimited
				}
				s.SetPhase(string(ph), e.Item.Text)
			case "assistant_message":
				j.appendLog(e.Item.Text)
				s.SetPhase(string(agentbackend.PhaseWorking), "")
			case "tool_call":
				act := ""
				if e.Item.ToolName != "" {
					act = "工具: " + e.Item.ToolName
				}
				s.SetPhase(string(agentbackend.PhaseWorking), act)
			case "delta", "reasoning":
				s.SetPhase(string(agentbackend.PhaseWorking), "")
			}
			if err := s.Item(e); err != nil {
				j.logf("turn.item: %v", err)
			}
		}
		d.Wait() // run errors are also emitted as failed items
		j.setAssistantReport(d.FinalReport())
	}()
	return r.done
}

// r2Self resolves the spawn-node executable the MCP server config names.
func (j *Job) r2Self() string {
	if j.e.cfg.Self != "" {
		return j.e.cfg.Self
	}
	if self, err := os.Executable(); err == nil {
		return self
	}
	return "spawn-node"
}

func forwardCommands(ctx context.Context, s *agentobs.TurnSession, d *streamDriver) {
	for {
		select {
		case <-ctx.Done():
			return
		case cmd := <-s.Commands():
			call, cancel := context.WithTimeout(ctx, 10*time.Second)
			ack, err := d.submit(call, cmd)
			cancel()
			if err != nil {
				why := err.Error()
				ack = TurnAck{MsgID: cmp.Or(cmd.MsgID, cmd.RequestID), Disposition: "rejected", Reason: &why}
			}
			_ = s.Ack(ack)
		}
	}
}

func (r *jobRuntime) close() {
	if r.cancel != nil {
		r.cancel()
	}
	if r.done != nil {
		<-r.done
	}
	if r.mcp != nil {
		_ = r.mcp.Close()
	}
	_ = os.Remove(filepath.Join(r.dir, "mcp"))
	_ = os.Remove(r.dir)
}

// Only inference is lent out. The original charges remain immutable for
// recovery, tier accounting and final settlement.
func (j *Job) engineSlot(ctx context.Context, park bool) {
	e, key := j.e, "agent_"+j.in.Engine
	n := j.charges[key]
	e.mu.Lock()
	defer e.mu.Unlock()
	for !park && j.parked && ctx.Err() == nil && e.used[key]+n > e.capacities[key] {
		e.mu.Unlock()
		sleepCtx(ctx, 100*time.Millisecond)
		e.mu.Lock()
	}
	if park != j.parked {
		if park {
			n = -n
		}
		e.used[key] += n
		j.parked = park
	}
}

// directWait is cmd.Wait's outcome.
type directWait struct {
	code   *int
	signal *int
	err    error
}

// structuredDrainGrace is how long the session gets to process the engine's
// final turn item after a normal child exit before cancellation.
const structuredDrainGrace = 5 * time.Second

func openPipe3() (inR, inW, outR, outW, errR, errW *os.File, err error) {
	var opened []*os.File
	mk := func() (*os.File, *os.File, error) {
		r, w, e := os.Pipe()
		if e == nil {
			opened = append(opened, r, w)
		}
		return r, w, e
	}
	if inR, inW, err = mk(); err == nil {
		if outR, outW, err = mk(); err == nil {
			errR, errW, err = mk()
		}
	}
	if err != nil {
		for _, f := range opened {
			_ = f.Close()
		}
	}
	return
}

func waitDirectCmd(cmd *exec.Cmd, onExit func()) directWait {
	err := cmd.Wait()
	onExit()
	w := directWait{err: err}
	if err == nil {
		c := 0
		w.code = &c
		return w
	}
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		if ws, ok := ee.Sys().(syscall.WaitStatus); ok && ws.Signaled() {
			s := int(ws.Signal())
			w.signal = &s
		} else {
			c := ee.ExitCode()
			w.code = &c
		}
	}
	return w
}

// runStructuredAttempt supervises a structured engine over direct OS pipes
// with no spawn-hc/PTY dependency.
func (j *Job) runStructuredAttempt(tmpDir string, envMap map[string]string) (exitCode *int, wrapErr string, handoff *result.AgentHandoff, done bool) {
	argv, err := j.r2Argv(envMap)
	if err != nil {
		j.appendLog("workspace: " + err.Error())
		if rt := j.r2.runtime; rt != nil {
			rt.close()
			j.r2.runtime = nil
		}
		j.finishResult(nil, r2ArgvWrapError(err), nil)
		return nil, "", nil, true
	}
	r := j.r2.runtime
	defer func() {
		if r != nil {
			r.close()
			if r.failed && exitCode != nil && *exitCode == 0 {
				*exitCode = 1
			}
			j.r2.runtime = nil
		}
	}()

	if t := procTicksNow(); t > launchSlackTicks {
		j.minStartTick = t - launchSlackTicks
	}
	j.mu.Lock()
	j.launchedMs = j.e.cfg.Now().UTC().UnixMilli()
	j.mu.Unlock()
	if err := j.persistLaunch(); err != nil {
		j.appendLog("record the launch: " + err.Error())
		j.finishResult(nil, result.WrapSandboxFailed, nil)
		return nil, "", nil, true
	}

	inR, inW, outR, outW, errR, errW, err := openPipe3()
	if err != nil {
		j.appendLog("structured pipe: " + err.Error())
		j.finishEarly(result.WrapSandboxFailed)
		return nil, "", nil, true
	}

	envSlice := make([]string, 0, len(envMap))
	for k, v := range envMap {
		envSlice = append(envSlice, k+"="+v)
	}
	sort.Strings(envSlice)
	cmd := exec.Command(argv[0], argv[1:]...)
	cmd.Dir, cmd.Env, cmd.Stdin, cmd.Stdout, cmd.Stderr = j.workDir, envSlice, inR, outW, errW
	setDirectProcAttr(cmd)

	if err := cmd.Start(); err != nil {
		for _, f := range []*os.File{inR, inW, outR, outW, errR, errW} {
			_ = f.Close()
		}
		j.appendLog("start structured engine: " + err.Error())
		j.finishEarly(result.WrapSandboxFailed)
		return nil, "", nil, true
	}
	_ = inR.Close()
	_ = outW.Close()
	_ = errW.Close()

	pid := cmd.Process.Pid
	startID, ok := j.e.cfg.ProcessStartID(pid)
	j.mu.Lock()
	j.herdrPID = pid
	if ok {
		j.herdrStartID = startID
	} else {
		j.herdrStartID = ""
	}
	j.mu.Unlock()
	j.notePersist()
	j.setPhase(proto.PhaseRunning)
	j.appendLog("started direct structured " + j.in.Engine + " (" + j.in.DriverKind + ")")
	j.emitObservation("control_only", "turn_started", "started "+j.in.Engine+" directly", []string{"spawn_control"}, map[string]any{
		"job_id": j.g.JobID, "lease_epoch": j.g.LeaseEpoch,
	})

	stderrDone := make(chan struct{})
	go func() {
		defer close(stderrDone)
		br := bufio.NewReaderSize(errR, 4<<10)
		for {
			line, isPrefix, rerr := br.ReadLine()
			if len(line) > 4<<10 {
				line = line[:4<<10]
			}
			if trimmed := strings.TrimRight(string(line), "\r"); strings.TrimSpace(trimmed) != "" {
				j.appendLog(trimmed)
			}
			for isPrefix {
				_, isPrefix, rerr = br.ReadLine()
				if rerr != nil {
					return
				}
			}
			if rerr != nil {
				return
			}
		}
	}()

	driver := &streamDriver{}
	sessDone := j.startStructuredSession(&pipeStream{r: outR, w: inW}, pid, r, driver)
	waitCh := make(chan directWait, 1)
	go func() {
		waitCh <- waitDirectCmd(cmd, func() {
			j.mu.Lock()
			j.herdrExited = true
			j.mu.Unlock()
		})
	}()

	turnTimer := time.NewTimer(j.turnTimeout())
	defer turnTimer.Stop()
	wrapC, stopWrap := j.armWrapUp(j.turnTimeout())
	defer stopWrap()
	ticker := time.NewTicker(j.e.cfg.PollInterval)
	defer ticker.Stop()

	var drainTimer *time.Timer
	var drainTimerC <-chan time.Time
	var waited directWait
	gotWait, normalExit := false, false

loop:
	for {
		select {
		case w := <-waitCh:
			waited, gotWait, normalExit = w, true, true
			if drainTimer != nil {
				drainTimer.Stop()
				handoff = j.drainHandoff("drain_completed")
			}
			break loop
		case <-wrapC:
			j.sendWrapUpStructured(driver)
		case <-j.ctx.Done():
			j.appendLog("lease ended while structured run active")
			r.cancel()
			j.forceTerminate()
			break loop
		case <-turnTimer.C:
			j.mu.Lock()
			if j.reason == "" {
				j.reason = "timed_out"
			}
			j.mu.Unlock()
			r.cancel()
			j.forceTerminate()
			break loop
		case <-j.drainCh:
			if drainTimer == nil {
				drainTimer = time.NewTimer(j.drainWait())
				drainTimerC = drainTimer.C
			}
		case <-drainTimerC:
			exitCode, wrapErr, handoff = nil, result.WrapAgentDrained, j.drainHandoff("drain")
			r.cancel()
			j.forceTerminate()
			break loop
		case <-ticker.C:
			j.pollTailUsage()
		}
	}
	if drainTimer != nil {
		drainTimer.Stop()
	}
	if !gotWait {
		select {
		case waited = <-waitCh:
			gotWait = true
		case <-time.After(j.e.cfg.SettleTimeout):
		}
	}
	grace := structuredDrainGrace
	if !normalExit {
		r.cancel()
		grace = 2 * time.Second
	}
	select {
	case <-sessDone:
	case <-time.After(grace):
		r.cancel()
		select {
		case <-sessDone:
		case <-time.After(2 * time.Second):
		}
	}
	select {
	case <-stderrDone:
	case <-time.After(2 * time.Second):
	}
	_ = errR.Close()
	j.setAssistantReport(driver.FinalReport())
	if rep := j.assistantReport(); rep != "" && j.r2 != nil {
		if err := persistAssistantReport(j.r2.dir, rep); err != nil {
			j.logf("persist assistant report: %v", err)
		}
	}

	if gotWait && wrapErr == "" {
		if waited.signal != nil {
			sig := *waited.signal
			j.mu.Lock()
			j.exitSignal = &sig
			j.mu.Unlock()
		} else if waited.code != nil {
			c := *waited.code
			exitCode = &c
		} else if waited.err != nil {
			j.appendLog("structured wait: " + waited.err.Error())
		}
	}
	return exitCode, wrapErr, handoff, false
}
