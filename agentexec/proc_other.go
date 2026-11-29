//go:build !linux && !darwin

package agentexec

func processStartID(int) (string, bool) {
	return "", false
}
