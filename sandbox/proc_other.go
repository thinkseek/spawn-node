//go:build !linux

package sandbox

import (
	"syscall"
	"time"
)

// KillProcessTree signals descendant processes on Linux; no-op elsewhere.
func KillProcessTree(int, syscall.Signal) []int { return nil }

// ReapDescendants reaps descendant processes on Linux; no-op elsewhere.
func ReapDescendants(int, time.Duration) {}
