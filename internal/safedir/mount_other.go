//go:build !linux

package safedir

import "os"

// MountID: no per-descriptor mount id here (0 for all; the device alone
// tells filesystems apart).
func MountID(*os.File) (uint64, error) { return 0, nil }
