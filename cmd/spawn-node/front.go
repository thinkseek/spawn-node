package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"

	"github.com/thinkseek/spawn-node/front"
)

func init() {
	commands["front"] = cmdFront
	extraUsage = append(extraUsage, `
  spawn-node front --serve edge [--core-sock <path>] [--listen <addr>] [--web <dir>]
      Serve the edge /api/* and SSE /api/stream proxy over local core.sock
      ($XDG_RUNTIME_DIR/spawn/core.sock) with zero DATABASE_URL credentials.
`)
}

func cmdFront(args []string, _ io.Reader, _, stderr io.Writer) int {
	fs := flag.NewFlagSet("front", flag.ContinueOnError)
	fs.SetOutput(stderr)
	serveMode := fs.String("serve", "", "front mode (must be \"edge\")")
	coreSock := fs.String("core-sock", "", "UNIX socket path (default $XDG_RUNTIME_DIR/spawn/core.sock)")
	listen := fs.String("listen", "127.0.0.1:8787", "TCP listen address")
	webDir := fs.String("web", "", "optional static web dist directory")
	if err := fs.Parse(args); err != nil {
		return exitUsage
	}
	if *serveMode != "edge" || fs.NArg() != 0 {
		fmt.Fprintln(stderr, "spawn-node front: --serve edge is required")
		return exitUsage
	}
	sock := *coreSock
	if sock == "" {
		runtimeDir := os.Getenv("XDG_RUNTIME_DIR")
		if runtimeDir == "" {
			fmt.Fprintln(stderr, "spawn-node front: --core-sock or XDG_RUNTIME_DIR is required")
			return exitUsage
		}
		sock = filepath.Join(runtimeDir, "spawn", "core.sock")
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := front.ListenAndServe(ctx, front.Config{
		CoreSock:   sock,
		ListenAddr: *listen,
		WebDir:     *webDir,
	}); err != nil {
		fmt.Fprintln(stderr, "spawn-node front:", err)
		return exitFailure
	}
	return exitOK
}
