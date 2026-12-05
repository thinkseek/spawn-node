//go:build unix

package agentexec

import (
	"os/exec"
	"syscall"
	"time"
)

// tmuxAttachSysProcAttr puts the tmux attach client in its own session with
// the PTY slave (child fd 0) as its controlling terminal. Setsid +
// Setctty/Ctty:0 is the standard pure-stdlib PTY spawn pattern; the child
// performs setsid(2) and TIOCSCTTY on the dup'd slave fd.
func tmuxAttachSysProcAttr() *syscall.SysProcAttr {
	return &syscall.SysProcAttr{Setsid: true, Setctty: true, Ctty: 0}
}

// terminateAttachClient gracefully stops ONLY the tmux attach-session child
// process (our direct child, its own session leader). It first sends
// SIGTERM and waits briefly for the client to detach cleanly, then SIGKILLs
// the child. The tmux server and the target session live in a separate
// daemon process and are never signaled here.
func terminateAttachClient(cmd *exec.Cmd, waitCh <-chan error) {
	if cmd == nil || cmd.Process == nil {
		return
	}
	_ = cmd.Process.Signal(syscall.SIGTERM)
	select {
	case <-waitCh:
		return
	case <-time.After(2 * time.Second):
	}
	_ = cmd.Process.Kill()
	select {
	case <-waitCh:
	case <-time.After(time.Second):
	}
}
