package sandbox

import (
	"os"
	"syscall"
	"time"
)

// waitDelay bounds how long the daemon waits for a job's output pipes to
// close after its leader exited (a stray descendant holding them).
const waitDelay = 5 * time.Second

func groupAttr() *syscall.SysProcAttr { return &syscall.SysProcAttr{Setpgid: true} }

func signalOf(ps *os.ProcessState) (int, bool) {
	ws, ok := ps.Sys().(syscall.WaitStatus)
	if !ok || !ws.Signaled() {
		return 0, false
	}
	return int(ws.Signal()), true
}
