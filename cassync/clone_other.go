//go:build !linux && !darwin

package cassync

import "os"

func cloneFile(*os.File, string) bool { return false }
