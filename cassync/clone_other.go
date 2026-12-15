//go:build !linux && !darwin

package cassync

import "os"

// CloneFile CoW-clones src to path when the filesystem supports it.
func CloneFile(*os.File, string) bool { return false }
