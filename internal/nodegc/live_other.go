//go:build !linux

package nodegc

// ReadLive has no /proc here: every candidate stays (unverified).
func ReadLive() (Live, error) { return Live{}, ErrUnsupported }
