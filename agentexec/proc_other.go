//go:build !linux && !darwin

package agentexec

import "os/exec"

// setDirectProcAttr is a no-op on platforms without process groups.
func setDirectProcAttr(*exec.Cmd) {}

func processStartID(int) (string, bool) {
	return "", false
}

func processExited(int) bool { return false }

// reapJobProcesses has no process-table scan here (agent capacity runs on
// Linux only): only spawn-hc can confirm an agent's exit.
func reapJobProcesses(ReapQuery) (int, error) { return 0, ErrNoProcessScan }

// procTicksNow has no /proc clock here: no watermark.
func procTicksNow() uint64 { return 0 }
