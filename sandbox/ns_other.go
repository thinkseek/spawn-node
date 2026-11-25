//go:build !linux

package sandbox

import (
	"context"
	"errors"
	"io"
)

// ErrUnsupported: the namespace sandbox needs Linux.
var ErrUnsupported = errors.New(ErrUnsupportedText)

// Namespace is the Tier 1 launcher; off Linux it refuses every plan.
type Namespace struct{ Exe string }

// Isolated is true (it would be, where it runs).
func (Namespace) Isolated() bool { return true }

// Supported reports whether this build has the namespace launcher.
func Supported() bool { return false }

// Start refuses: no namespaces here.
func (Namespace) Start(context.Context, *Plan, io.Writer, io.Writer) (*Process, error) {
	return nil, ErrUnsupported
}

// RunInit is `spawn-node sandbox-init`; off Linux it fails.
func RunInit() int { return 1 }
