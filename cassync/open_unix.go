//go:build unix

package cassync

import "syscall"

const captureOpenFlags = syscall.O_NONBLOCK
