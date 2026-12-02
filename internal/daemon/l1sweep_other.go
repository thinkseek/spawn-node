//go:build !linux

package daemon

import "os"

// mountID: no per-descriptor mount id here (0 for all; the device alone
// tells filesystems apart).
func mountID(*os.File) (uint64, error) { return 0, nil }
