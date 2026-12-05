package agentexec

import (
	"io"

	"github.com/thinkseek/spawn-node/proto"
)

// ptyDevice is the platform Unix PTY master used by the native tmux attach
// path. It is an io.ReadWriteCloser plus an immediate window-size update.
// Implementations are provided per GOOS in pty_linux.go / pty_darwin.go and
// a non-Unix stub in pty_other.go.
type ptyDevice interface {
	io.ReadWriteCloser
	Resize(cols, rows uint16) error
}

// clampPTYSize bounds the initial attach geometry to the bridge contract,
// falling back to the conventional 80x24 when the gateway supplied a
// degenerate size. Inbound resize frames are strictly validated earlier in
// the agentobs session; this only guards the initial attach_open values.
func clampPTYCols(cols uint16) uint16 {
	if cols < proto.BridgeResizeMinCols || cols > proto.BridgeResizeMaxCols {
		return 80
	}
	return cols
}

func clampPTYRows(rows uint16) uint16 {
	if rows < proto.BridgeResizeMinRows || rows > proto.BridgeResizeMaxRows {
		return 24
	}
	return rows
}
