package agentexec

import (
	"context"
	"time"

	"github.com/thinkseek/spawn-node/agentobs"
	"github.com/thinkseek/spawn-node/proto"
)

// runAdopted supervises a detached spawn-hc session Executor.Adopt
// re-attached at startup (spawn-node#32). Unlike Job.run it never launches
// a terminal: the surviving hc-* pane and its agent process already run.
// It re-drives the same observation path as a fresh job — tailUsage feeds
// transcript usage lines into the real Pusher, the tail offset is persisted
// to the CursorStore each tick, and real turn boundaries queue the serial
// checkpoint worker — while sampling the pane for its end. When the pane
// ends it runs the same usage drain/ack, commit and result path as a normal
// run; the deferred cleanup forgets/taints the Job and runs r2Done (which
// drains turn checkpoints and pushes the closing boundary).
func (j *Job) runAdopted() {
	defer func() {
		if j.r2 != nil && j.r2.tailer != nil {
			j.r2.tailer.Close()
		}
		// For an adopted job, ensureSettled verifies the surviving pane has
		// actually exited (and terminates it on cancel/revoke) before
		// releasing capacity charges or deleting the workspace directory.
		if j.ensureSettled() {
			j.e.forget(j)
			j.r2Done()
		} else {
			j.e.taint(j)
		}
		close(j.done)
		r := j.getReason()
		if r != "fenced" && r != "revoked" && r != "drain_timeout" {
			j.e.cfg.OnFinished(proto.JobEpoch{JobID: j.g.JobID, LeaseEpoch: j.g.LeaseEpoch})
		}
	}()

	j.setPhase(proto.PhaseRunning)
	j.appendLog("hot-reload: adopted live terminal " + j.herdrAddr + " (" + j.in.Engine + ")")

	ticker := time.NewTicker(j.e.cfg.PollInterval)
	defer ticker.Stop()

	// Drain cooperation: RequestDrain closes drainCh with a deadline; arm a
	// one-shot timer that asks the surviving pane to terminate at the
	// deadline (the next sample observes its end and completes normally).
	var drainC <-chan time.Time
	var drainTimer *time.Timer
	armDrain := func() {
		j.mu.Lock()
		dl := j.drainDeadline
		j.mu.Unlock()
		wait := time.Until(dl)
		if wait <= 0 {
			j.forceTerminate()
			return
		}
		drainTimer = time.NewTimer(wait)
		drainC = drainTimer.C
	}
	defer func() {
		if drainTimer != nil {
			drainTimer.Stop()
		}
	}()

	var exitCode *int
loop:
	for {
		select {
		case <-j.ctx.Done():
			break loop
		case <-j.drainCh:
			if drainTimer == nil {
				armDrain()
			}
		case <-drainC:
			j.appendLog("hot-reload: drain deadline reached; terminating adopted pane")
			j.forceTerminate()
			drainC = nil
		case <-ticker.C:
			ended, code := j.sampleAdoptedPane()
			if _, err := j.tailUsage(false); err != nil {
				j.logf("tail usage: %v", err) // the final drain decides
			}
			j.persistTailCursor()
			if ended {
				exitCode = code
				break loop
			}
		}
	}

	j.setPhase(proto.PhaseCollecting)
	if !j.ensureSettled() {
		j.appendLog("the adopted agent's exit was not confirmed: no usage delivered, no work returned")
		j.usageFailed = true
	}
	usageComplete := true
	if j.r2 != nil {
		// The surviving wrapper/engine may still have appended its last
		// lines; read the whole transcript and wait for acknowledgements.
		usageComplete = j.drainUsage()
	}
	if j.e.cfg.Pusher != nil && j.r2 != nil && j.r2.usageSent && !j.usageFailed {
		if err := j.awaitUsageAck(); err != nil {
			j.appendLog("usage not delivered: " + err.Error())
			j.usageFailed = true
		} else if j.r2.agyTailer != nil && j.e.cfg.Pusher.LastQueuedID(j.localTerm) > j.r2.lastUsageID {
			flushCtx, flushCancel := context.WithTimeout(context.Background(), 3*time.Second)
			if err := j.e.cfg.Pusher.FlushTerminal(flushCtx, j.localTerm); err != nil && j.getReason() == "" {
				j.logf("flush trailing agy events on finish: %v", err)
			}
			flushCancel()
		}
	}
	if exitCode == nil {
		exitCode = j.endExit()
	}
	if j.r2 != nil && usageComplete && !j.usageFailed && j.getReason() == "" && j.finalize() {
		// Durably before the result, exactly as the live run path.
		if err := markUsageAcked(j.r2.dir); err != nil {
			j.appendLog("usage acknowledgement not recorded: " + err.Error())
			j.usageFailed = true
		} else {
			j.agentReturnReady = true
		}
	}
	j.finishResult(exitCode, "", nil)
}

// sampleAdoptedPane asks spawn-hc once (bounded) how the adopted pane is.
// It records the end via noteEnd (exit/signal/reason) and returns whether
// supervision should end and the pane's exit code when spawn-hc gave one.
// A spawn-hc error is tolerated (the next tick retries): an outage must not
// end adoption while the detached turn may still run.
func (j *Job) sampleAdoptedPane() (bool, *int) {
	addr := j.herdrAddr
	if addr == "" || j.client == nil {
		return false, nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	info, err := j.client.GetTerminal(ctx, addr)
	if err != nil {
		if IsNotFound(err) {
			// The pane record was dropped (spawn-hc restarted): no exit
			// outcome is made up; the completion path records a failure.
			j.mu.Lock()
			j.herdrExited = true
			j.mu.Unlock()
			return true, nil
		}
		j.logf("adopt: terminal.get failed: %v", err)
		return false, nil
	}
	if info.Alive && info.Exit == nil {
		if info.PID > 1 {
			j.mu.Lock()
			needProbe := j.herdrPID != info.PID || j.herdrStartID == ""
			j.herdrPID = info.PID
			j.mu.Unlock()
			if needProbe {
				if sid, ok := j.e.cfg.ProcessStartID(info.PID); ok {
					j.mu.Lock()
					j.herdrStartID = sid
					j.mu.Unlock()
				}
			}
		}
		return false, nil
	}
	j.noteEnd(info)
	if info.Exit != nil {
		c := *info.Exit
		return true, &c
	}
	return true, nil
}

// persistTailCursor writes the tailer's current line-aligned offset to the
// CursorStore (merged max) when it advanced since the last tick, so the
// next handover/crash resumes exactly after the last processed transcript
// line without rewriting the cursor file on every poll. Called on the
// observation goroutine, which alone drives the tailer.
func (j *Job) persistTailCursor() {
	st := j.r2
	if st == nil || j.e.cfg.Cursors == nil || j.localTerm == "" {
		return
	}
	var off int64
	switch {
	case st.agyTailer != nil:
		off = st.agyTailer.Offset()
	case st.tailer != nil:
		off = st.tailer.Offset()
	default:
		return
	}
	if off <= 0 || off == st.lastCursorOff {
		return
	}
	st.lastCursorOff = off
	if err := j.e.cfg.Cursors.Advance(j.localTerm, agentobs.TerminalCursor{
		TranscriptOffset: off,
		UpdatedMs:        j.e.cfg.Now().UnixMilli(),
	}); err != nil {
		j.logf("persist transcript cursor: %v", err)
	}
}
