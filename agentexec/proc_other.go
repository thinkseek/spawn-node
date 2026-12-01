//go:build !linux && !darwin

package agentexec

func processStartID(int) (string, bool) {
	return "", false
}

func processExited(int) bool { return false }

// reapJobProcesses has no process-table scan here (agent capacity runs on
// Linux only): only spawn-hc can confirm an agent's exit.
func reapJobProcesses([]string) (int, error) { return 0, ErrNoProcessScan }
