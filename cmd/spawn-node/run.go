package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"sync"

	"github.com/thinkseek/spawn-node/agentexec"
	"github.com/thinkseek/spawn-node/identity"
	"github.com/thinkseek/spawn-node/internal/buildinfo"
	"github.com/thinkseek/spawn-node/internal/daemon"
	"github.com/thinkseek/spawn-node/internal/transport"
	"github.com/thinkseek/spawn-node/internal/upgrade"
	"github.com/thinkseek/spawn-node/sandbox"
	"github.com/thinkseek/spawn-node/spec"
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
      agent_engines, gate_cap_mb, min_free_gb, the readiness floors,
      gc_quotas, peer_mirrors and guardian apply in place (config.reloaded). A change to any other key,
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

// runUpgradeConfigHook lets tests redirect auto-upgrade bookkeeping to a
// temporary binary directory instead of the test binary's directory.
var runUpgradeConfigHook func(*upgrade.Config)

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
	keepAgentSocketFlag := fs.String("keep-agent-socket", "", "optional local keep-agent Unix socket path (or SPAWN_KEEP_AGENT_SOCKET)")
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
	dir, err := rootDir(*root)
	if err != nil {
		return fail(err)
	}
	st, err := identity.Open(filepath.Join(dir, "state"))
	if err != nil {
		if errors.Is(err, identity.ErrLocked) {
			logger.Print(err)
			return exitIdentityLocked
		}
		return fail(err)
	}
	defer st.Close()

	// Pure operator CLI/env value validation and the enrollment check run
	// before trial bookkeeping: a stray flag typo or an un-enrolled --root
	// invocation must never burn MaxStarts or roll back a healthy trial
	// binary.
	preDrain, err := resolvePositiveDuration("drain-timeout", *drainTimeoutFlag, flagWasSet(fs, "drain-timeout"), "SPAWN_NODE_DRAIN_TIMEOUT", 0)
	if err != nil {
		fmt.Fprintln(stderr, "spawn-node run:", err)
		return exitUsage
	}
	g, err := transport.ParseGateway(*gateway, nil)
	if err != nil {
		return fail(err)
	}
	if !st.HasPrimary() || !st.HasKey() {
		// An un-enrolled root never starts the daemon or touches trial
		// state; still surface an invalid config as a usage error so the
		// config diagnostics do not depend on enrollment.
		if _, cfgErr := daemon.LoadConfig(configPath); cfgErr != nil {
			if errors.Is(cfgErr, daemon.ErrInvalidConfig) {
				fmt.Fprintln(stderr, "spawn-node run:", cfgErr)
				return exitUsage
			}
			return fail(cfgErr)
		}
		return fail(errors.New("not enrolled: run spawn-node enroll first"))
	}

	// Auto-upgrade trial bookkeeping runs only for a real daemon start:
	// flags parsed, the identity lock held, operator CLI/env values valid
	// and the identity enrolled, so --help, invalid flags/values, an
	// un-enrolled root, or a duplicate daemon never burn MaxStarts and
	// trigger a false crash_loop rollback (spawn-node#26 §4). With no trial
	// file this is a cheap no-op and leaves the daemon untouched. It runs
	// before config load and the post-config validations so a regressed
	// trial binary that fails any of them still counts its start and rolls
	// back through AfterRun below instead of crash-looping forever.
	upgLog := log.New(stderr, "spawn-node: ", log.LstdFlags|log.Lmsgprefix)
	upgCfg := upgrade.Config{
		CurrentSHA: buildinfo.SHA(),
		Enabled:    upgrade.AutoEnabled(os.Getenv, os.Getenv("INVOCATION_ID")),
		Logf:       upgLog.Printf,
	}
	if runUpgradeConfigHook != nil {
		runUpgradeConfigHook(&upgCfg)
	}
	upg := upgrade.New(upgCfg)
	if code := upg.Bootstrap(); code != 0 {
		return code
	}
	// Early post-bootstrap failures settle the trial via AfterRun so a
	// non-zero exit before the first signed beat rolls back (crash_loop).
	earlyExit := func(code int) int {
		if rc, handled := upg.AfterRun(code); handled {
			logger.Printf("auto-upgrade: trial rollback settled; exiting %d", rc)
			return rc
		}
		return code
	}
	earlyFail := func(err error) int {
		logger.Print(err)
		return earlyExit(exitFailure)
	}
	earlyUsage := func(err error) int {
		fmt.Fprintln(stderr, "spawn-node run:", err)
		return earlyExit(exitUsage)
	}

	cfg, err := daemon.LoadConfig(configPath)
	if err != nil {
		if errors.Is(err, daemon.ErrInvalidConfig) {
			return earlyUsage(err)
		}
		return earlyFail(err)
	}
	drainTimeout := preDrain
	if drainTimeout <= 0 {
		drainTimeout = cfg.ParsedDrainTimeout()
	}
	baseSpec := loadEffectiveBaseSpec(filepath.Join(dir, "state"), cfg)
	keepAgentSocket, keepRoutes, zeroKeep := daemon.EffectiveKeep(*keepAgentSocketFlag, os.Getenv("SPAWN_KEEP_AGENT_SOCKET"), cfg, baseSpec)
	if err := spec.ValidateKeepConfig(keepAgentSocket, keepRoutes); err != nil {
		return earlyUsage(err)
	}
	if err := agentexec.ValidateGuardianConfigForNode(cfg.Guardian, zeroKeep); err != nil {
		return earlyUsage(err)
	}

	drainCh := make(chan struct{})
	reloadCh := make(chan struct{}, 1)
	handoverCh := make(chan struct{}, 1)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// triggerDrain closes drainCh exactly once, shared by the signal
	// handler and the auto-upgrade manager's post-swap graceful handover,
	// so a signal racing an upgrade drain can never close a closed channel.
	var drainOnce sync.Once
	triggerDrain := func() { drainOnce.Do(func() { close(drainCh) }) }
	upg.SetDrain(triggerDrain)
	// A no_beat rollback inside the daemon ends the process with code 1 so
	// systemd Restart=always boots the restored previous binary.
	upg.SetOnExit(func(int) { cancel() })
	// handoverFired is set by the daemon's PR-C2 handover loop after it
	// has persisted the detached lease manifest and asked the run context
	// to cancel; cmdRun then exits 0 so systemd Restart=always boots the
	// new image, whose Executor.Adopt reconnects the live hc-* sessions.
	var handoverMu sync.Mutex
	handoverFired := false
	markHandover := func() {
		handoverMu.Lock()
		handoverFired = true
		handoverMu.Unlock()
		cancel()
	}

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
				if isHandoverSignal(sig) {
					// PR-C2: the daemon persists the detached lease
					// manifest and exits promptly; the restarted image
					// adopts the live hc-* sessions. Do not enter the
					// drain path (agent turns stay alive in spawn-hc).
					select {
					case handoverCh <- struct{}{}:
						logger.Printf("received %s: preparing hot-reload handover", sig)
					default:
						logger.Printf("received %s: a handover is already pending", sig)
					}
					continue
				}
				if !draining {
					draining = true
					logger.Printf("received %s: entering graceful drain (timeout %s)", sig, drainTimeout)
					triggerDrain()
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
		Gateway:         g,
		Root:            dir,
		State:           st,
		Config:          cfg,
		Drain:           drainCh,
		DrainTimeout:    drainTimeout,
		KeepAgentSocket: keepAgentSocket,
		Logf:            logger.Printf,
		ConfigPath:      configPath,
		Reload:          reloadCh,
		Upgrade:         upg,
		Handover:        handoverCh,
		OnHandover:      markHandover,
	}
	if runHook != nil {
		runHook(&opt)
	}
	err = daemon.Run(ctx, opt)
	handoverMu.Lock()
	handedOver := handoverFired
	handoverMu.Unlock()
	if handedOver {
		// The PR-C2 manifest is persisted and the run context cancelled;
		// exit 0 so systemd Restart=always starts the new image, which
		// runs Executor.Adopt and reports the adopted sessions.
		logger.Print("hot-reload handover complete; exiting for restart adoption")
		return exitOK
	}
	// Auto-upgrade trial outcome at process exit: a trial build that exits
	// non-zero before its first signed beat is rolled back (crash_loop);
	// the no_beat watchdog already performed its rollback and requested
	// code 1. Exit codes 76/78 pass through untouched so systemd's
	// RestartPreventExitStatus keeps them non-restarting.
	exitCode := 0
	if err != nil {
		if ec, ok := daemon.ExitCode(err); ok {
			exitCode = ec
		} else {
			exitCode = exitFailure
		}
	}
	if rc, handled := upg.AfterRun(exitCode); handled {
		logger.Printf("auto-upgrade: trial rollback settled; exiting %d", rc)
		return rc
	}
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
