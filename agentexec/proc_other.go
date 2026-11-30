//go:build !linux && !darwin

package agentexec

func processStartID(int) (string, bool) {
	return "", false
}

func processExited(int) bool { return false }
