package agentexec

import (
	"cmp"
	"context"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"time"

	"github.com/thinkseek/spawn-node/agentobs"
)

type jobRuntime struct {
	dir, id  string
	cancel   context.CancelFunc
	done     chan struct{}
	fallback atomic.Bool
	failed   bool // read after done
}

func (j *Job) readScreen(addr string) (string, error) {
	if r := j.r2; r != nil && r.runtime != nil && !r.runtime.fallback.Load() {
		return "", nil
	}
	return j.client.ReadTerminal(j.ctx, addr, 120)
}

func (j *Job) startStructured(l *Launch) error {
	dir, err := os.MkdirTemp(l.Dir, "runtime-")
	if err != nil {
		return err
	}
	ctx, cancel := context.WithCancel(j.ctx)
	r := &jobRuntime{dir: dir, id: j.in.SessionID, cancel: cancel, done: make(chan struct{})}
	j.r2.runtime = r
	l.Runtime = dir
	// agent-wrap opens stdio and the PTY relay in order before starting
	// the engine. All subsequent connections are isolated MCP clients.
	mcp, err := listenJob(dir)
	if err != nil {
		close(r.done)
		return err
	}
	fallback := l.Engine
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
		if !j.r2.unattended && j.in.InitialPrompt != "" {
			fallback = append(fallback, "--", j.in.InitialPrompt)
		}
		l.Engine = []string{bin, "app-server"}
	case "acp":
		l.Engine = []string{bin, "acp"}
		if j.r2.unattended {
			l.Engine = append(l.Engine, "--dangerously-skip-permissions")
		}
	}
	spec := Spec{slot: j.engineSlot, Kind: j.in.DriverKind, Prompt: j.in.InitialPrompt, Model: j.in.Model, Self: l.Self, Runtime: dir, OneShot: j.r2.unattended, Cwd: cmp.Or(l.SnapshotDir, filepath.Join(l.Scratch(), "ws"))}
	go func() {
		defer close(r.done)
		defer cancel()
		context.AfterFunc(ctx, func() { mcp.Close() })
		conn, err := mcp.AcceptUnix()
		if err != nil {
			return
		}
		defer conn.Close()
		context.AfterFunc(ctx, func() { conn.Close() })
		var mode [1]byte
		if _, err = io.ReadFull(conn, mode[:]); err != nil {
			return
		}
		if mode[0] == 0 {
			r.fallback.Store(true)
			j.appendLog("Codex app-server unavailable, using PTY")
			_ = json.NewEncoder(conn).Encode(fallback)
			return
		}
		tty, err := mcp.AcceptUnix()
		if err != nil {
			return
		}
		defer tty.Close()
		s, err := j.e.cfg.Bridge.OpenTurnSession(r.id, j.launch, spec.Kind)
		if err != nil {
			j.appendLog(err.Error())
			r.failed = true
			return
		}
		defer s.Close()
		spec.Stream = conn
		d := &streamDriver{}
		if err = s.WaitReady(ctx); err == nil {
			err = d.Start(ctx, spec)
		}
		if err != nil {
			j.appendLog(err.Error())
			r.failed = true
			return
		}
		defer d.Close()
		defer j.engineSlot(d.ctx, false) // cancelled jobs still settle against their original charge
		go serveMCP(ctx, mcp, d.tools(s.Call))
		go forwardCommands(ctx, s, d)
		go terminalInput(ctx, tty, d)
		for e := range d.Events() {
			if e.Item.Kind != "assistant_delta" && e.Item.Kind != "reasoning" {
				tty.SetWriteDeadline(time.Now().Add(time.Second))
				fmt.Fprintln(tty, e.Item.Kind, agentobs.RedactString(e.Item.ToolName+" "+e.Item.Text))
			}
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
	return nil
}

func terminalInput(ctx context.Context, tty net.Conn, d *streamDriver) {
	scan := jsonLines(tty)
	for scan.Scan() {
		if text := strings.TrimSpace(scan.Text()); text != "" {
			d.submit(ctx, agentobs.TurnCommand{Type: "terminal", MsgID: rand.Text(), Text: text})
		}
	}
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
	r.cancel()
	<-r.done
	os.Remove(filepath.Join(r.dir, "mcp"))
	os.Remove(r.dir)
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
