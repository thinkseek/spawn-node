package agentexec

import (
	"cmp"
	"context"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"time"

	"github.com/thinkseek/spawn-node/agentobs"
	"github.com/thinkseek/spawn-node/proto"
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
		StructuredDriver: true,
		DriverKind:       j.in.DriverKind,
	}
}

// startStructuredSession opens the TurnSession, drives the wire codec over
// stream and bridges MCP/commands/events. It returns r.done, closed when the
// whole session has stopped; r.failed is meaningful only after it closes.
func (j *Job) startStructuredSession(stream engineStream, pid int, r *jobRuntime) <-chan struct{} {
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
		spec := Spec{
			Stream:  stream,
			slot:    j.engineSlot,
			Kind:    j.in.DriverKind,
			Prompt:  j.in.InitialPrompt,
			Model:   j.in.Model,
			Self:    j.r2Self(),
			Runtime: r.dir,
			OneShot: j.r2.unattended,
			Cwd:     cmp.Or(j.r2.snapshotDir, filepath.Join(ScratchDir(j.r2.dir, j.r2.ask.Tier), "ws")),
		}
		d := &streamDriver{}
		if err := d.Start(ctx, spec); err != nil {
			j.appendLog(err.Error())
			r.failed = true
			return
		}
		defer d.Close()
		defer j.engineSlot(d.ctx, false) // cancelled jobs still settle against their original charge
		go serveMCP(ctx, r.mcp, d.tools(s.Call))
		go forwardCommands(ctx, s, d)
		for e := range d.Events() {
			if e.Item.Kind == "assistant_message" || e.Item.Kind == "failed" {
				j.appendLog(e.Item.Text)
			}
			if e.Item.Kind == "failed" {
				r.failed = true
			}
			if err := s.Item(e); err != nil {
				j.logf("turn.item: %v", err)
			}
		}
		d.Wait() // run errors are also emitted as failed items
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
				ack = TurnAck{MsgID: cmd.MsgID, Disposition: "rejected", Reason: &why}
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
