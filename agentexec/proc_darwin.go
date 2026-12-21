//go:build darwin

package agentexec

import (
	"context"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// setDirectProcAttr puts a directly supervised structured child in its own
// process group so SIGTERM/SIGKILL can reap the whole engine tree.
func setDirectProcAttr(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
}

// processStartID returns a normalized process start timestamp on Darwin
// using `/bin/ps -o lstart= -p <pid>` to guard against PID reuse before fencing.
func processStartID(pid int) (string, bool) {
	if pid <= 1 {
		return "", false
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "/bin/ps", "-o", "lstart=", "-p", strconv.Itoa(pid))
	cmd.Env = []string{"LC_ALL=C", "TZ=UTC"}
	out, err := cmd.Output()
	if err != nil {
		return "", false
	}
	norm := strings.Join(strings.Fields(string(out)), " ")
	if norm == "" {
		return "", false
	}
	return "darwin:" + norm, true
}

// processExited: Darwin has no cheap state probe; kill(pid, 0) and the
// start time stand.
func processExited(int) bool { return false }

// reapJobProcesses has no process-table scan here (agent capacity runs on
// Linux only): only spawn-hc can confirm an agent's exit.
func reapJobProcesses(ReapQuery) (int, error) { return 0, ErrNoProcessScan }

// procTicksNow has no /proc clock here: no watermark.
func procTicksNow() uint64 { return 0 }
