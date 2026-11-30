package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"path/filepath"
	"sync"

	"github.com/thinkseek/spawn-node/identity"
	"github.com/thinkseek/spawn-node/internal/daemon"
	"github.com/thinkseek/spawn-node/internal/transport"
	"github.com/thinkseek/spawn-node/sandbox"
)

func init() {
	commands["run"] = cmdRun
	commands["sandbox-init"] = cmdSandboxInit
	extraUsage = append(extraUsage, runUsage+`  spawn-node sandbox-init
      Internal: the job helper the daemon re-executes inside a new user and
      mount namespace. Not for direct use.
`)
}

// runUsage is `spawn-node run`'s help (also `spawn-node run --help`).
const runUsage = `
  spawn-node run --gateway <url> [--root <dir>] [--config <file>] [--drain-timeout <dur>]
      Beat, sync what need_sync names, run gate grants in the sandbox and
      upload their results, until stopped. SIGUSR1 or SIGTERM starts graceful
      epoch drain (default timeout 5m, or SPAWN_NODE_DRAIN_TIMEOUT); a second
      SIGTERM forces immediate shutdown.
      SIGHUP (systemctl reload) re-reads --config as one transaction applied
      between two beats. labels, resources_total, capacities_total, versions,
      agent_engines, gate_cap_mb, min_free_gb, the readiness floors and
      gc_quotas apply in place (config.reloaded). A change to any other key,
      or an unknown top-level key, refuses the whole reload
      (config.reload_refused). A file that is not exactly one JSON object, a
      wrong type or out-of-range value, an unknown field inside a typed
      nested object such as resources_total, min_free_gb over gate_cap_mb, or
      a change (new capacities, or floors that would make the node unready)
      whose next heartbeat would pass 4 KiB fail it (config.reload_failed). Both keep the running configuration; the
      events name keys only, never values.
      Exit 0: clean drain. Exit 124: drain timeout exceeded. Exit 78: revoked
      (do not restart). Exit 76: another process owns this identity
      (stale_boot). The config file (JSON) sets work_root,
      forbid_readable_paths, gate_pg_bin (N252: /data00/spawn-toolchain/bin),
      holds, capacities, drain_timeout.
`

// runHook lets tests adjust the daemon's options.
var runHook func(*daemon.Options)

// runSignalSource lets tests inject SIGUSR1/SIGTERM deterministically.
var runSignalSource = defaultRunSignalSource

func cmdRun(args []string, _ io.Reader, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("run", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() {} // -h/--help prints runUsage below; a bad flag says why
	gateway := fs.String("gateway", "", "gateway base URL (https://host[/prefix])")
	root := fs.String("root", "", "state root (default $HOME/.spawn-node)")
	config := fs.String("config", "", "node configuration file (JSON)")
	drainTimeoutFlag := fs.String("drain-timeout", "", "graceful drain timeout (default 5m, or SPAWN_NODE_DRAIN_TIMEOUT)")
	switch err := fs.Parse(args); {
	case errors.Is(err, flag.ErrHelp):
		fmt.Fprint(stdout, "usage:"+runUsage+"\nflags:\n")
		fs.SetOutput(stdout)
		fs.PrintDefaults()
		return 0
	case err != nil:
		return exitUsage // the flag package said what is wrong
	case *gateway == "" || fs.NArg() != 0:
		fmt.Fprintln(stderr, "spawn-node run: --gateway is required")
		return exitUsage
	}
	logger := log.New(stderr, "spawn-node: ", log.LstdFlags|log.Lmsgprefix)
	fail := func(err error) int { logger.Print(err); return exitFailure }

	configPath := *config
	if configPath != "" {
		if abs, err := filepath.Abs(configPath); err == nil {
			configPath = abs // SIGHUP re-reads it whatever the cwd is then
		}
	}
	cfg, err := daemon.LoadConfig(configPath)
	if err != nil {
		if errors.Is(err, daemon.ErrInvalidConfig) {
			fmt.Fprintln(stderr, "spawn-node run:", err)
			return exitUsage
		}
		return fail(err)
	}
	drainTimeout, err := resolvePositiveDuration("drain-timeout", *drainTimeoutFlag, flagWasSet(fs, "drain-timeout"), "SPAWN_NODE_DRAIN_TIMEOUT", cfg.ParsedDrainTimeout())
	if err != nil {
		fmt.Fprintln(stderr, "spawn-node run:", err)
		return exitUsage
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

	drainCh := make(chan struct{})
	reloadCh := make(chan struct{}, 1)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	sigCh, stopSig := runSignalSource()
	defer stopSig()
	runDone := make(chan struct{})
	var sigWG sync.WaitGroup
	sigWG.Add(1)
	go func() {
		defer sigWG.Done()
		draining := false
		for {
			select {
			case <-runDone:
				return
			case sig, ok := <-sigCh:
				if !ok {
					return
				}
				if isReloadSignal(sig) {
					select {
					case reloadCh <- struct{}{}:
						logger.Printf("received %s: reloading configuration", sig)
					default:
						logger.Printf("received %s: a reload is already pending", sig)
					}
					continue
				}
				if !draining {
					draining = true
					logger.Printf("received %s: entering graceful drain (timeout %s)", sig, drainTimeout)
					close(drainCh)
					continue
				}
				if isDrainOnlySignal(sig) {
					logger.Printf("received %s: already draining", sig)
					continue
				}
				logger.Printf("received %s during drain: forcing immediate shutdown", sig)
				cancel()
				return
			}
		}
	}()
	defer func() {
		close(runDone)
		sigWG.Wait()
	}()

	opt := daemon.Options{
		Gateway:      g,
		Root:         dir,
		State:        st,
		Config:       cfg,
		Drain:        drainCh,
		DrainTimeout: drainTimeout,
		Logf:         logger.Printf,
		ConfigPath:   configPath,
		Reload:       reloadCh,
	}
	if runHook != nil {
		runHook(&opt)
	}
	err = daemon.Run(ctx, opt)
	if code, ok := daemon.ExitCode(err); ok {
		logger.Print(err)
		return code
	}
	if err != nil {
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
