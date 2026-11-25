package leases

import (
	"errors"
	"os/exec"
	"sync"
	"syscall"
	"time"
)

// Job is a running job: a process group the manager can signal.
type Job interface {
	Pgid() int
	Done() <-chan struct{}
	// ExitCode is valid after Done: the exit status, or -1 for a signal.
	ExitCode() int
}

// Proc is a Job made from an exec.Cmd started in its own process group.
type Proc struct {
	cmd  *exec.Cmd
	done chan struct{}
	mu   sync.Mutex
	code int
}

// StartCommand starts cmd as the leader of a new process group.
func StartCommand(cmd *exec.Cmd) (*Proc, error) {
	if cmd.SysProcAttr == nil {
		cmd.SysProcAttr = &syscall.SysProcAttr{}
	}
	cmd.SysProcAttr.Setpgid = true
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	p := &Proc{cmd: cmd, done: make(chan struct{})}
	go func() {
		err := cmd.Wait()
		code := 0
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			code = ee.ExitCode() // -1 when killed by a signal
		} else if err != nil {
			code = -1
		}
		p.mu.Lock()
		p.code = code
		p.mu.Unlock()
		close(p.done)
	}()
	return p, nil
}

// Pgid is the leader's pid, which is the group id.
func (p *Proc) Pgid() int { return p.cmd.Process.Pid }

// Done is closed when the leader has been reaped.
func (p *Proc) Done() <-chan struct{} { return p.done }

// ExitCode is the leader's exit status, -1 for a signal.
func (p *Proc) ExitCode() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.code
}

// KillGroup sends SIGTERM to the job's process group, waits up to grace
// for the leader to exit, then sends SIGKILL to whatever is left of the
// group. It returns when the leader has been reaped (or after a further
// grace if it never is).
func KillGroup(j Job, grace time.Duration) {
	pgid := j.Pgid()
	if pgid <= 1 {
		// No group (yet): a Canceler stops by itself; wait for it.
		if _, ok := j.(Canceler); ok {
			select {
			case <-j.Done():
			case <-time.After(2*grace + time.Second):
			}
		}
		return // never signal init's group or "every process"
	}
	_ = syscall.Kill(-pgid, syscall.SIGTERM)
	select {
	case <-j.Done():
	case <-time.After(grace):
	}
	_ = syscall.Kill(-pgid, syscall.SIGKILL) // ESRCH when the group is gone
	select {
	case <-j.Done():
	case <-time.After(grace + time.Second):
	}
}
