package upgrade

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/thinkseek/spawn-node/proto"
)

// FetchBlob downloads the content-addressed asset digest through the
// node's signed artifact route and returns the path to the verified bytes
// (the existing artifacts.Fetcher verifies the SHA-256 while committing
// to the CAS store).
type FetchBlob func(ctx context.Context, digest string) (string, error)

// CheckVersion runs a staged binary's `version` subcommand and returns its
// trimmed combined output. The default executes `<binPath> version` with
// the caller's (10 s) context.
type CheckVersion func(ctx context.Context, binPath string) (string, error)

// Config configures a Manager. Zero values get safe defaults except
// BinDir/CurrentSHA, which Bootstrap derives from the running executable
// and buildinfo when empty.
type Config struct {
	BinDir         string
	CurrentSHA     string
	Platform       string
	Enabled        bool // follow offers (systemd + kill switch resolved by AutoEnabled)
	Logf           func(format string, a ...any)
	Now            func() time.Time
	NoBeatTimeout  time.Duration
	VersionTimeout time.Duration

	// FetchBlob is bound by the daemon to artifacts.Fetcher; tests inject.
	FetchBlob FetchBlob
	// CheckVersion defaults to executing the staged binary.
	CheckVersion CheckVersion

	// Drain is invoked after a successful swap to start the daemon's
	// graceful drain (same path as SIGUSR1/SIGTERM); systemd then restarts
	// the new image.
	Drain func()
	// OnExit is invoked with the exit code after a rollback that must end
	// the process (no_beat watchdog). The command wires it to cancel the
	// run context and record the code.
	OnExit func(code int)
}

// Manager owns one process's upgrade state: the trial record, the beat
// report, the single in-flight offer and the no-beat watchdog. A Manager
// is safe for concurrent use from the beat loop, the ack path and the
// upgrade worker goroutine.
type Manager struct {
	cfg Config

	// trialMu serializes every trial-state transition (Bootstrap, signed beat
	// confirmation, no-beat watchdog rollback, pre-beat exit rollback, swap
	// and failure markers) so a rollback can never interleave with a healthy
	// build's first signed beat.
	trialMu        sync.Mutex
	testWatchTrial func()

	mu     sync.Mutex
	trial  *Record
	report *proto.Upgrade
	// beatConfirmed is closed by the first signed 200 of the process.
	beatConfirmed chan struct{}
	beatOnce      sync.Once
	// trialBuild is true when Bootstrap found a pending trial naming the
	// running build: this boot is the trial image awaiting its first beat.
	trialBuild bool
	busy       bool

	offerCh chan *proto.Release

	exitDone atomic.Bool
	exitCode atomic.Int32
	exitCh   chan struct{}
}

// New builds a Manager with defaults.
func New(cfg Config) *Manager {
	if cfg.Logf == nil {
		cfg.Logf = func(string, ...any) {}
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.NoBeatTimeout <= 0 {
		cfg.NoBeatTimeout = DefaultNoBeatTimeout
	}
	if cfg.VersionTimeout <= 0 {
		cfg.VersionTimeout = DefaultVersionTimeout
	}
	if cfg.Platform == "" {
		cfg.Platform = PlatformKey(runtime.GOOS, runtime.GOARCH)
	}
	if cfg.CheckVersion == nil {
		cfg.CheckVersion = defaultCheckVersion
	}
	return &Manager{
		cfg:           cfg,
		beatConfirmed: make(chan struct{}),
		offerCh:       make(chan *proto.Release, 1),
		exitCh:        make(chan struct{}),
	}
}

// SetDrain wires the graceful-drain trigger after construction (the command
// creates its drain channel after the top-of-run Bootstrap).
func (m *Manager) SetDrain(fn func()) { m.cfg.Drain = fn }

// SetOnExit wires the rollback-exit callback.
func (m *Manager) SetOnExit(fn func(int)) { m.cfg.OnExit = fn }

// SetFetcher binds the signed artifact downloader.
func (m *Manager) SetFetcher(f FetchBlob) { m.cfg.FetchBlob = f }

func (m *Manager) logf(format string, a ...any) { m.cfg.Logf("upgrade: "+format, a...) }

func (m *Manager) layout() Layout { return Layout{Dir: m.cfg.BinDir} }

// Bootstrap runs the trial bookkeeping at the start of a real daemon run
// (after flags are parsed and the identity lock is held). It returns a
// non-zero exit code when the 4th-start crash_loop rollback was performed
// and the command must exit immediately with that code.
func (m *Manager) Bootstrap() int {
	m.trialMu.Lock()
	defer m.trialMu.Unlock()
	if m.cfg.BinDir == "" {
		exe, err := os.Executable()
		if err != nil || exe == "" {
			m.logf("cannot locate executable (%v); auto-upgrade trial disabled", err)
			return 0
		}
		m.cfg.BinDir = filepath.Dir(exe)
	}
	l := m.layout()
	rec, err := ReadRecord(l.Trial())
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return 0 // steady: no trial file
		}
		// A corrupt trial must not wedge every restart; quarantine by
		// removing our own atomic file and continue steady.
		m.logf("trial file unreadable (%v); discarding", err)
		_ = os.Remove(l.Trial())
		return 0
	}

	m.mu.Lock()
	m.trial = rec
	m.mu.Unlock()

	switch {
	case rec.RolledBack != "":
		// The restored (or any later) build keeps the marker and reports it;
		// OnOffer refuses offers with seq <= rolled-back seq until a strictly
		// newer publication arrives.
		m.logf("rollback marker seq=%d target=%s reason=%s; not retrying seq<=%d",
			rec.Seq, rec.RolledBack, rec.Reason, rec.Seq)
		return 0

	case rec.To != "":
		if !proto.BuildSHASame(rec.To, m.cfg.CurrentSHA) {
			// A hand install always wins: the trial names a build other
			// than the one actually running.
			m.logf("trial seq=%d targets %s but running %s; hand install wins, removing trial",
				rec.Seq, rec.To, m.cfg.CurrentSHA)
			if err := os.Remove(l.Trial()); err != nil && !errors.Is(err, os.ErrNotExist) {
				m.logf("remove superseded trial: %v", err)
			}
			m.mu.Lock()
			m.trial = nil
			m.mu.Unlock()
			return 0
		}
		// This process IS the trial build: count the start before anything
		// else runs.
		rec.Starts++
		if rec.Starts >= MaxStarts {
			m.logf("trial seq=%d reached start %d (>= %d); rolling back crash_loop",
				rec.Seq, rec.Starts, MaxStarts)
			rb, rerr := Rollback(l, rec, proto.UpgradeReasonCrashLoop)
			if rerr != nil {
				m.logf("crash_loop rollback failed: %v", rerr)
				return 1
			}
			m.mu.Lock()
			m.trial = rb
			m.report = &proto.Upgrade{Seq: rb.Seq, State: proto.UpgradeStateRolledBack,
				BuildSHA: rb.RolledBack, Reason: proto.UpgradeReasonCrashLoop}
			m.mu.Unlock()
			m.requestExit(1)
			return 1
		}
		if err := WriteRecordAtomic(l.Trial(), rec); err != nil {
			m.logf("persist trial starts=%d: %v", rec.Starts, err)
		}
		m.mu.Lock()
		m.trial = rec
		m.trialBuild = true
		m.mu.Unlock()
		m.logf("trial seq=%d build %s start %d/%d; awaiting first signed beat",
			rec.Seq, rec.To, rec.Starts, MaxStarts)
		return 0

	default:
		_ = os.Remove(l.Trial())
		m.mu.Lock()
		m.trial = nil
		m.mu.Unlock()
		return 0
	}
}

// Report returns the beat's optional upgrade block (a fresh pointer or
// nil). It is called from every beat build and must not block.
func (m *Manager) Report() *proto.Upgrade {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.report != nil {
		return cloneUpgrade(m.report)
	}
	if m.trial != nil {
		if m.trial.RolledBack != "" {
			return &proto.Upgrade{Seq: m.trial.Seq, State: proto.UpgradeStateRolledBack,
				BuildSHA: m.trial.RolledBack, Reason: m.trial.Reason}
		}
		if m.trial.To != "" {
			return &proto.Upgrade{Seq: m.trial.Seq, State: proto.UpgradeStateUpgrading,
				BuildSHA: m.trial.To}
		}
	}
	return nil
}

// OnSignedBeat is called after every verified HTTP 200 to a beat. The
// first signed beat of a trial build is the good end: delete the trial and
// clear the progress block.
func (m *Manager) OnSignedBeat() {
	m.trialMu.Lock()
	defer m.trialMu.Unlock()
	m.beatOnce.Do(func() { close(m.beatConfirmed) })
	m.mu.Lock()
	defer m.mu.Unlock()
	m.beatOKLocked()
}

// beatOKLocked records the first successful beat and completes a good
// trial. Caller holds m.mu.
func (m *Manager) beatOKLocked() {
	if m.trial != nil && m.trial.To != "" && proto.BuildSHASame(m.trial.To, m.cfg.CurrentSHA) {
		if err := os.Remove(m.layout().Trial()); err != nil && !errors.Is(err, os.ErrNotExist) {
			m.logf("delete confirmed trial: %v", err)
		} else {
			m.logf("trial seq=%d build %s beat signed; trial cleared", m.trial.Seq, m.trial.To)
		}
		m.trial = nil
		m.report = nil
		m.trialBuild = false
	}
}

// OnOffer hands a signed Ack's optional release to the manager. It is
// non-blocking: validation and the in-memory `upgrading` report happen
// synchronously; the actual fetch/swap runs in Run's worker.
func (m *Manager) OnOffer(r *proto.Release) {
	if r == nil {
		return
	}
	if err := proto.ValidateRelease(r); err != nil {
		m.logf("ignoring invalid release offer: %v", err)
		return
	}
	m.mu.Lock()
	if !m.cfg.Enabled {
		m.mu.Unlock()
		return
	}
	if m.busy {
		m.mu.Unlock()
		m.logf("offer seq=%d ignored: an upgrade is already in flight", r.Seq)
		return
	}
	// This node already rolled back at or after this publication: the
	// persisted rolled-back marker blocks any offer with seq <= rolled-back
	// seq until a strictly newer monotonic seq is offered.
	if m.trial != nil && m.trial.RolledBack != "" && r.Seq <= m.trial.Seq {
		m.mu.Unlock()
		m.logf("offer seq=%d <= rolled back seq=%d on this node; not retrying", r.Seq, m.trial.Seq)
		return
	}
	if proto.BuildSHASame(r.BuildSHA, m.cfg.CurrentSHA) {
		m.mu.Unlock()
		return // already the target build
	}
	// Do not start another upgrade while a pending trial exists (either we
	// are the trial image awaiting its first beat, or we already swapped
	// and are draining to restart into it).
	if m.trial != nil && m.trial.To != "" {
		m.mu.Unlock()
		return
	}
	m.busy = true
	m.report = &proto.Upgrade{Seq: r.Seq, State: proto.UpgradeStateUpgrading, BuildSHA: r.BuildSHA}
	m.mu.Unlock()

	select {
	case m.offerCh <- r:
	default:
		m.setBusy(false)
		m.logf("offer seq=%d dropped: worker queue full", r.Seq)
	}
}

func (m *Manager) setBusy(v bool) {
	m.mu.Lock()
	m.busy = v
	m.mu.Unlock()
}

// Run processes offers serially and arms the no-beat watchdog for a
// trial boot. It returns when ctx is cancelled.
func (m *Manager) Run(ctx context.Context) {
	go m.watchNoBeat(ctx)
	for {
		select {
		case <-ctx.Done():
			return
		case r := <-m.offerCh:
			m.handleOffer(ctx, r)
		}
	}
}

// watchNoBeat rolls back a trial build that never produces a signed beat
// within NoBeatTimeout. A confirmed beat or ctx cancellation disarms it.
func (m *Manager) watchNoBeat(ctx context.Context) {
	m.mu.Lock()
	armed := m.trialBuild
	timeout := m.cfg.NoBeatTimeout
	m.mu.Unlock()
	if !armed {
		return
	}
	t := time.NewTimer(timeout)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return
	case <-m.beatConfirmed:
		return
	case <-t.C:
	}
	if m.testWatchTrial != nil {
		m.testWatchTrial()
	}
	m.trialMu.Lock()
	m.mu.Lock()
	if m.beatConfirmedOnce() {
		m.mu.Unlock()
		m.trialMu.Unlock()
		return
	}
	rec := m.trial
	stillTrial := rec != nil && rec.To != "" && proto.BuildSHASame(rec.To, m.cfg.CurrentSHA)
	m.mu.Unlock()
	if !stillTrial {
		m.trialMu.Unlock()
		return
	}
	m.logf("no signed beat within %s for trial seq=%d; rolling back no_beat", timeout, rec.Seq)
	rb, err := Rollback(m.layout(), rec, proto.UpgradeReasonNoBeat)
	if err != nil {
		m.trialMu.Unlock()
		m.logf("no_beat rollback failed: %v", err)
		return
	}
	m.mu.Lock()
	m.trial = rb
	m.report = &proto.Upgrade{Seq: rb.Seq, State: proto.UpgradeStateRolledBack,
		BuildSHA: rb.RolledBack, Reason: proto.UpgradeReasonNoBeat}
	m.trialBuild = false
	m.mu.Unlock()
	m.trialMu.Unlock()
	m.requestExit(1)
}

// handleOffer runs one release to completion: fetch, hash-verify, stage,
// version-probe, swap, then graceful drain. Any failure persists a
// rolled-back marker with the closed reason and reports it.
func (m *Manager) handleOffer(ctx context.Context, r *proto.Release) {
	swapped := false
	defer func() {
		if !swapped {
			m.setBusy(false)
		}
	}()
	m.logf("following release seq=%d tag=%s sha=%s platform=%s", r.Seq, r.Tag, r.BuildSHA, m.cfg.Platform)
	if ctx.Err() != nil {
		m.cancelOffer(r, "start", ctx.Err())
		return
	}

	digest, ok := r.Assets[m.cfg.Platform]
	if !ok {
		m.failOffer(r, proto.UpgradeReasonFetchFailed,
			fmt.Errorf("release has no asset for platform %q (have %v)", m.cfg.Platform, assetKeys(r.Assets)))
		return
	}
	if m.cfg.FetchBlob == nil {
		m.failOffer(r, proto.UpgradeReasonFetchFailed, errors.New("artifact fetcher not bound"))
		return
	}
	blobPath, err := m.cfg.FetchBlob(ctx, digest)
	if err != nil {
		if ctx.Err() != nil {
			m.cancelOffer(r, "fetch", ctx.Err())
			return
		}
		m.failOffer(r, proto.UpgradeReasonFetchFailed, fmt.Errorf("fetch %s: %w", digest, err))
		return
	}
	// The Fetcher already verifies the CAS commit; hash the returned file
	// once more against the offer digest as the explicit pre-swap check.
	if err := VerifyFileSHA256(blobPath, digest); err != nil {
		if ctx.Err() != nil {
			m.cancelOffer(r, "verify", ctx.Err())
			return
		}
		m.failOffer(r, proto.UpgradeReasonVerifyFailed, err)
		return
	}
	staged, err := StageBinary(blobPath, m.cfg.BinDir)
	if err != nil {
		if ctx.Err() != nil {
			_ = os.Remove(m.layout().New())
			m.cancelOffer(r, "stage", ctx.Err())
			return
		}
		m.failOffer(r, proto.UpgradeReasonFetchFailed, fmt.Errorf("stage binary: %w", err))
		return
	}
	vtimeout := m.cfg.VersionTimeout
	if vtimeout <= 0 {
		vtimeout = DefaultVersionTimeout
	}
	vctx, cancel := context.WithTimeout(ctx, vtimeout)
	line, verr := m.cfg.CheckVersion(vctx, staged)
	cancel()
	if ctx.Err() != nil {
		_ = os.Remove(staged)
		m.cancelOffer(r, "version probe", ctx.Err())
		return
	}
	if verr != nil || !versionMatches(line, r.BuildSHA) {
		_ = os.Remove(staged)
		m.failOffer(r, proto.UpgradeReasonVerifyFailed,
			fmt.Errorf("version probe failed (line=%q): %w", strings.TrimSpace(line), verr))
		return
	}

	rec := &Record{Seq: r.Seq, To: r.BuildSHA, Starts: 0}
	m.trialMu.Lock()
	if err := Swap(m.layout(), rec, m.logf); err != nil {
		m.trialMu.Unlock()
		_ = os.Remove(m.layout().New()) // best-effort; harmless if the rename already consumed it
		m.failOffer(r, proto.UpgradeReasonFetchFailed, fmt.Errorf("swap binary: %w", err))
		return
	}
	m.mu.Lock()
	m.trial = rec
	m.report = &proto.Upgrade{Seq: rec.Seq, State: proto.UpgradeStateUpgrading, BuildSHA: rec.To}
	m.busy = true // stay busy through asynchronous drain until process restart
	swapped = true
	m.mu.Unlock()
	m.trialMu.Unlock()
	m.logf("release seq=%d installed as %s; requesting graceful drain for restart", r.Seq, BinFile)
	if m.cfg.Drain != nil {
		m.cfg.Drain()
	}
}

// cancelOffer aborts an in-flight offer when the manager's run context is
// cancelled (e.g. handover, OnExit, or shutdown SIGTERM) without persisting a
// rolled-back marker or overwriting any existing trial state.
func (m *Manager) cancelOffer(r *proto.Release, stage string, cause error) {
	m.logf("release seq=%d cancelled during %s (%v); leaving trial state untouched", r.Seq, stage, cause)
	m.trialMu.Lock()
	m.mu.Lock()
	if m.report != nil && m.report.Seq == r.Seq && m.report.State == proto.UpgradeStateUpgrading {
		m.report = nil
	}
	m.mu.Unlock()
	m.trialMu.Unlock()
}

// failOffer records a failed attempt as a rolled-back marker (persisted so
// restarts and the control plane see the circuit breaker) and sets the beat
// report. The running binary is untouched for pre-swap failures; for a
// post-swap failure Swap itself is the last step and errors there are rare.
func (m *Manager) failOffer(r *proto.Release, reason string, cause error) {
	m.logf("release seq=%d failed: reason=%s: %v", r.Seq, reason, cause)
	rb := &Record{Seq: r.Seq, RolledBack: r.BuildSHA, Reason: reason}
	m.trialMu.Lock()
	if err := WriteRecordAtomic(m.layout().Trial(), rb); err != nil {
		m.logf("persist rolled-back trial: %v", err)
	}
	m.mu.Lock()
	m.trial = rb
	m.report = &proto.Upgrade{Seq: r.Seq, State: proto.UpgradeStateRolledBack,
		BuildSHA: r.BuildSHA, Reason: reason}
	m.mu.Unlock()
	m.trialMu.Unlock()
}

// AfterRun applies the "non-zero exit before the first signed beat"
// rollback at the top-level command after daemon.Run returns. exitCode is
// the code the command would return (0 for a clean run). It returns the
// code the command should exit with and whether the upgrade layer handled
// it. Codes 76 (stale boot) and 78 (revoked) are preserved because
// systemd's RestartPreventExitStatus must keep them non-restarting.
func (m *Manager) AfterRun(exitCode int) (int, bool) {
	if c, ok := m.ExitCode(); ok {
		return c, true // no-beat watchdog already rolled back and requested exit
	}
	m.trialMu.Lock()
	defer m.trialMu.Unlock()
	m.mu.Lock()
	trialBuild := m.trial != nil && m.trial.To != "" &&
		proto.BuildSHASame(m.trial.To, m.cfg.CurrentSHA) && !m.beatConfirmedOnce()
	rec := m.trial
	m.mu.Unlock()
	if !trialBuild || rec == nil {
		return exitCode, false
	}
	if exitCode == 76 || exitCode == 78 {
		m.logf("trial build exited %d before a signed beat; preserving RestartPrevent code", exitCode)
		return exitCode, false
	}
	if exitCode == 0 {
		// Clean exit (e.g. SIGTERM drain with no work): systemd restarts the
		// same trial image; start counting and the 120 s guard still apply.
		return 0, false
	}
	m.logf("trial build exited %d before a signed beat; rolling back crash_loop", exitCode)
	rb, err := Rollback(m.layout(), rec, proto.UpgradeReasonCrashLoop)
	if err != nil {
		m.logf("pre-beat exit rollback failed: %v", err)
		return exitCode, false
	}
	m.mu.Lock()
	m.trial = rb
	m.report = &proto.Upgrade{Seq: rb.Seq, State: proto.UpgradeStateRolledBack,
		BuildSHA: rb.RolledBack, Reason: proto.UpgradeReasonCrashLoop}
	m.mu.Unlock()
	return 1, true
}

// beatConfirmedOnce reports whether OnSignedBeat has run. Caller holds m.mu
// or accepts the channel close as the source of truth; this helper is used
// under m.mu in AfterRun.
func (m *Manager) beatConfirmedOnce() bool {
	select {
	case <-m.beatConfirmed:
		return true
	default:
		return false
	}
}

// ExitCode returns a requested process exit code (from the no-beat
// rollback) once.
func (m *Manager) ExitCode() (int, bool) {
	if c := m.exitCode.Load(); c != 0 {
		return int(c), true
	}
	return 0, false
}

func (m *Manager) requestExit(code int) {
	if !m.exitDone.CompareAndSwap(false, true) {
		return
	}
	m.exitCode.Store(int32(code))
	close(m.exitCh)
	if m.cfg.OnExit != nil {
		m.cfg.OnExit(code)
	}
}

// ExitCh is closed when the manager requests the process exit (tests).
func (m *Manager) ExitCh() <-chan struct{} { return m.exitCh }

// defaultCheckVersion executes `<binPath> version` with the given context
// and returns the trimmed combined output.
func defaultCheckVersion(ctx context.Context, binPath string) (string, error) {
	cmd := exec.CommandContext(ctx, binPath, "version")
	var buf bytes.Buffer
	cmd.Stdout = &buf
	cmd.Stderr = &buf
	err := cmd.Run()
	return strings.TrimSpace(buf.String()), err
}

// versionMatches verifies the probe line is `spawn-node <version> <sha>`
// whose commit token is the target build under the same prefix rule the
// control plane uses for offer equality.
func versionMatches(line, targetSHA string) bool {
	f := strings.Fields(line)
	if len(f) < 2 || f[0] != "spawn-node" {
		return false
	}
	shaTok := f[len(f)-1]
	if !proto.ValidBuildSHA(shaTok) {
		return false
	}
	return proto.BuildSHASame(shaTok, targetSHA)
}

func cloneUpgrade(u *proto.Upgrade) *proto.Upgrade {
	cp := *u
	return &cp
}

func assetKeys(m map[string]string) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	return keys
}
