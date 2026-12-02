package agentexec

import (
	"os"
	"syscall"
	"time"
)

// quiesceChildren is quiesceAt on this namespace's /proc: in the jail's
// PID namespace, every other process but its init killed and waited for.
func quiesceChildren() error {
	_, err := quiesceAt("/proc", os.Getpid(), func() error { return syscall.Kill(-1, syscall.SIGKILL) }, 10*time.Second)
	return err
}
