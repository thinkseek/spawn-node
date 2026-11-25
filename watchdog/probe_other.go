//go:build !linux

package watchdog

import "errors"

var errUnsupported = errors.New("watchdog: /proc is Linux only")

// HostProbe is unavailable off Linux: the watchdog then sees nothing and
// never kills (only the Direct test launcher runs jobs there).
type HostProbe struct{}

// Shmem is not available.
func (HostProbe) Shmem() (int64, error) { return 0, errUnsupported }

// Slot is not available.
func (HostProbe) Slot(int, string) (int64, int64, error) { return 0, 0, errUnsupported }

// Supported reports whether the host probe works here.
func Supported() bool { return false }
