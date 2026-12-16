//go:build !linux

package gatetoolchain

import "context"

// Probe returns ErrUnsupportedPlatform on non-Linux hosts.
func Probe(context.Context, string) (ProbeResult, error) {
	return ProbeResult{}, ErrUnsupportedPlatform
}
