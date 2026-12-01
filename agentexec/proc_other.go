//go:build !linux && !darwin

package agentexec

func processStartID(int) (string, bool) {
	return "", false
}

func processExited(int) bool { return false }

// reapJobProcesses has no process-table scan here (agent capacity runs on
// Linux only): it finds nothing.
func reapJobProcesses(string, string) (int, error) { return 0, nil }
