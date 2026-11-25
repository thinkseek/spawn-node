package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"

	"github.com/thinkseek/spawn-node/identity"
	"github.com/thinkseek/spawn-node/internal/daemon"
	"github.com/thinkseek/spawn-node/internal/transport"
	"github.com/thinkseek/spawn-node/sandbox"
)

func init() {
	commands["run"] = cmdRun
	commands["sandbox-init"] = cmdSandboxInit
	extraUsage = append(extraUsage, `
  spawn-node run --gateway <url> [--root <dir>] [--config <file>]
      Beat, sync what need_sync names, run gate grants in the sandbox and
      upload their results, until stopped. Exit 78: revoked (do not
      restart). Exit 76: another process owns this identity (stale_boot).
      The config file (JSON) sets work_root, forbid_readable_paths,
      gate_pg_bin (N252: /data00/spawn-toolchain/bin), holds, capacities.
  spawn-node sandbox-init
      Internal: the job helper the daemon re-executes inside a new user and
      mount namespace. Not for direct use.
`)
}

// runHook lets tests adjust the daemon's options.
var runHook func(*daemon.Options)

func cmdRun(args []string, _ io.Reader, _, stderr io.Writer) int {
	fs := flag.NewFlagSet("run", flag.ContinueOnError)
	fs.SetOutput(stderr)
	gateway := fs.String("gateway", "", "gateway base URL (https://host[/prefix])")
	root := fs.String("root", "", "state root (default $HOME/.spawn-node)")
	config := fs.String("config", "", "node configuration file (JSON)")
	if err := fs.Parse(args); err != nil || *gateway == "" || fs.NArg() != 0 {
		fmt.Fprintln(stderr, "spawn-node run: --gateway is required")
		return exitUsage
	}
	logger := log.New(stderr, "spawn-node: ", log.LstdFlags|log.Lmsgprefix)
	fail := func(err error) int { logger.Print(err); return exitFailure }

	cfg, err := daemon.LoadConfig(*config)
	if err != nil {
		return fail(err)
	}
	g, err := transport.ParseGateway(*gateway, nil)
	if err != nil {
		return fail(err)
	}
	dir, err := rootDir(*root)
	if err != nil {
		return fail(err)
	}
	st, err := identity.Open(filepath.Join(dir, "state"))
	if err != nil {
		return fail(err)
	}
	defer st.Close()
	if !st.HasPrimary() || !st.HasKey() {
		return fail(errors.New("not enrolled: run spawn-node enroll first"))
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	opt := daemon.Options{Gateway: g, Root: dir, State: st, Config: cfg, Logf: logger.Printf}
	if runHook != nil {
		runHook(&opt)
	}
	err = daemon.Run(ctx, opt)
	if code, ok := daemon.ExitCode(err); ok {
		logger.Print(err)
		return code
	}
	if err != nil && !errors.Is(err, context.Canceled) {
		return fail(err)
	}
	return exitOK
}

func cmdSandboxInit(args []string, _ io.Reader, _, stderr io.Writer) int {
	if len(args) != 0 {
		fmt.Fprintln(stderr, "spawn-node sandbox-init: takes no argument")
		return exitUsage
	}
	if !sandbox.Supported() {
		fmt.Fprintln(stderr, "spawn-node sandbox-init:", sandbox.ErrUnsupportedText)
		return exitFailure
	}
	return sandbox.RunInit()
}
