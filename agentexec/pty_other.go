//go:build !unix

package agentexec

import (
	"errors"
	"os"
	"os/exec"
	"syscall"
)

// errPTYUnsupported is returned on platforms without the Unix PTY helper;
// attachTmux then falls back to the capture-pane polling stream.
var errPTYUnsupported = errors.New("native PTY tmux attach is only supported on unix-like platforms")

func openSystemPTY(_, _ uint16) (ptyDevice, *os.File, error) {
	return nil, nil, errPTYUnsupported
}

func tmuxAttachSysProcAttr() *syscall.SysProcAttr {
	return &syscall.SysProcAttr{}
}

func terminateAttachClient(cmd *exec.Cmd, waitCh <-chan error) {
	if cmd == nil || cmd.Process == nil {
		return
	}
	_ = cmd.Process.Kill()
	select {
	case <-waitCh:
	default:
	}
}
