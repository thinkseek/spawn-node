//go:build !linux

package agentexec

import "errors"

func socketPeerPID(string) (int, error) {
	return 0, errors.New("cgroup placement needs Linux")
}
