//go:build !linux && !darwin

package agentexec

import "context"

func scanHostProcs(context.Context) ([]HostProc, error) {
	return nil, nil
}
