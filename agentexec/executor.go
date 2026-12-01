package agentexec

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/thinkseek/spawn-node/agentobs"
	"github.com/thinkseek/spawn-node/heartbeat"
	"github.com/thinkseek/spawn-node/leases"
	"github.com/thinkseek/spawn-node/proto"
	"github.com/thinkseek/spawn-node/result"
)

const (
	// DefaultTurnTimeout bounds one agent lease Turn execution unless Grant.TimeoutS overrides it.
	DefaultTurnTimeout = time.Hour
	// DefaultDrainCutoffReserve leaves time before DrainTimeout to flush events and upload meta/log.
	DefaultDrainCutoffReserve = 15 * time.Second
	// DefaultPollInterval sets how often running terminals are sampled.
	DefaultPollInterval = 250 * time.Millisecond
	// MaxConsecutiveHerdrErrors aborts a supervised agent job fail-closed if spawn-hc is unreachable.
	MaxConsecutiveHerdrErrors = 5
)

// LocalTerminalName deterministically maps a grant job ID onto a valid single-segment
// node-local Herdr terminal identifier matching `^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`.
func LocalTerminalName(jobID string) string {
	var b strings.Builder
	b.WriteString("a-")
	for i := 0; i < len(jobID) && b.Len() < 64; i++ {
		c := jobID[i]
		if (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-' {
			b.WriteByte(c)
		}
	}
	name := b.String()
	if name == "a-" || !proto.ValidNodeLocalTerminal(name) {
		sum := proto.SHA256Hex([]byte(jobID))
		return "a-" + sum[:16]
	}
	return name
}

// Config configures an agent lease Executor.
type Config struct {
	WorkRoot       string
	ForbiddenRoots []string
	Host           string
	Node           string
	Tier           string
	BootID         string
	Capacities     map[string]int64
	Engines        map[string]string // optional explicit binary per engine
	Path           string
	Home           string
	PollInterval   time.Duration
	MaxLogBytes    int
	MaxHerdrErrors int

	HerdrSocket string
	Herdr       HerdrAPI // optional injected client (tests)

	// Confinement is how engines start: Bwrap on a Linux node with the
	// namespace sandbox, Unconfined only where the control plane sends
	// attended sessions alone. Required: New refuses a nil one.
	Confinement Confinement
	Pusher      *agentobs.Pusher
	Cursors     *agentobs.CursorStore

	// BlindWindow bounds how long spawn-hc may be unreachable while the
	// agent's own process (pid + start_id) is verifiably alive before a
	// failed terminal.get counts as a strike (0 or above MaxBlindWindow:
	// MaxBlindWindow).
	BlindWindow time.Duration

	ProcessStartID   func(pid int) (string, bool)
	ProcessAlive     func(pid int) bool // kill(pid, 0); nil: this host's
	KillProcessGroup func(pid int, expectedStartID string, sig syscall.Signal) error
	Logf             func(format string, a ...any)
	Now              func() time.Time
	OnFinished       func(proto.JobEpoch)
}

// Executor launches and supervises `JobKind::Agent` leases via `spawn-hc`.
type Executor struct {
	cfg Config

	mu         sync.Mutex
	capacities map[string]int64
	used       map[string]int64
	engines    map[string]string
}

// New constructs a new Agent Executor.
func New(cfg Config) (*Executor, error) {
	if cfg.Confinement == nil {
		return nil, errors.New("agentexec: no confinement (Bwrap or Unconfined)")
	}
	if cfg.Logf == nil {
		cfg.Logf = func(string, ...any) {}
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.OnFinished == nil {
		cfg.OnFinished = func(proto.JobEpoch) {}
	}
	if cfg.PollInterval <= 0 {
		cfg.PollInterval = DefaultPollInterval
	}
	if cfg.MaxLogBytes <= 0 {
		cfg.MaxLogBytes = proto.MaxResultLog
	}
	if cfg.MaxHerdrErrors <= 0 {
		cfg.MaxHerdrErrors = MaxConsecutiveHerdrErrors
	}
	if cfg.ProcessStartID == nil {
		cfg.ProcessStartID = processStartID
	}
	if cfg.ProcessAlive == nil {
		cfg.ProcessAlive = processAlive
	}
	if cfg.KillProcessGroup == nil {
		cfg.KillProcessGroup = defaultKillProcessGroup
	}
	if cfg.BlindWindow <= 0 || cfg.BlindWindow > MaxBlindWindow {
		cfg.BlindWindow = MaxBlindWindow
	}
	caps := make(map[string]int64, len(cfg.Capacities))
	for k, v := range cfg.Capacities {
		caps[k] = v
	}
	e := &Executor{
		cfg:        cfg,
		capacities: caps,
		used:       map[string]int64{},
	}
	e.UpdateEngines(cfg.Engines)
	return e, nil
}

// UpdateEngines replaces the explicit binary per engine (config reload);
// it applies to the next engine launch, never to a running one.
func (e *Executor) UpdateEngines(engines map[string]string) {
	m := make(map[string]string, len(engines))
	for k, v := range engines {
		m[k] = v
	}
	e.mu.Lock()
	e.engines = m
	e.mu.Unlock()
}

// UpdateCapacities updates runtime slot limits (e.g. after engine readiness probes).
func (e *Executor) UpdateCapacities(caps map[string]int64) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.capacities = make(map[string]int64, len(caps))
	for k, v := range caps {
		e.capacities[k] = v
	}
}

func (e *Executor) herdrClient() (HerdrAPI, error) {
	if e.cfg.Herdr != nil {
		return e.cfg.Herdr, nil
	}
	sock := e.cfg.HerdrSocket
	if sock == "" {
		cands := DiscoverHerdrSockets(os.Environ())
		if len(cands) == 0 {
			return nil, errors.New("no spawn-hc socket available")
		}
		sock = cands[0]
	} else if err := verifySocketOwnerAndMode(sock, false); err != nil {
		return nil, err
	}
	return NewHerdrClient(sock), nil
}

// reserve takes the grant's slots and, in the same critical section, the
// engine's configured binary: admission and the binary it launches come
// from one configuration generation, whatever a reload swaps in later.
func (e *Executor) reserve(cost map[string]int64, engine string) (map[string]int64, string, error) {
	charges := make(map[string]int64)
	for k, v := range cost {
		if v > 0 {
			charges[k] = v
		}
	}
	eKey := "agent_" + engine

	e.mu.Lock()
	defer e.mu.Unlock()
	// Always enforce the engine pool quota if configured, even if grant overrides Cost with agent_session.
	if engineTotal, hasEnginePool := e.capacities[eKey]; hasEnginePool {
		if engineTotal <= 0 {
			return nil, "", fmt.Errorf("%w: engine pool %s unavailable", heartbeat.ErrRefused, eKey)
		}
		if charges[eKey] == 0 {
			charges[eKey] = 1
		}
	} else if len(charges) == 0 {
		charges["agent_session"] = 1
	}

	for k, need := range charges {
		total, ok := e.capacities[k]
		if !ok || total <= 0 || e.used[k]+need > total {
			return nil, "", fmt.Errorf("%w: no free slot in %s", heartbeat.ErrRefused, k)
		}
	}
	for k, need := range charges {
		e.used[k] += need
	}
	return charges, e.engines[engine], nil
}

func (e *Executor) release(charges map[string]int64) {
	e.mu.Lock()
	defer e.mu.Unlock()
	for k, n := range charges {
		e.used[k] -= n
		if e.used[k] <= 0 {
			delete(e.used, k)
		}
	}
}

// Start validates an agent grant, confines its workdir, reserves its pool slot, and starts supervision.
func (e *Executor) Start(g *proto.Grant, resultDir string) (leases.Job, error) {
	if g == nil || g.Kind != proto.JobKindAgent {
		return nil, fmt.Errorf("%w: unsupported kind %q", heartbeat.ErrRefused, g.Kind)
	}
	in, err := proto.ParseAgentGrantInputs(g.Inputs)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", heartbeat.ErrRefused, err)
	}
	if err := proto.CheckGrantEnvForKind(proto.JobKindAgent, g.Env); err != nil {
		return nil, fmt.Errorf("%w: %v", heartbeat.ErrRefused, err)
	}
	workDir, err := e.resolveWorkDir(g, in)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", heartbeat.ErrRefused, err)
	}
	client, err := e.herdrClient()
	if err != nil {
		return nil, fmt.Errorf("%w: %v", heartbeat.ErrRefused, err)
	}
	charges, bin, err := e.reserve(g.Cost, in.Engine)
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(resultDir, 0o700); err != nil {
		e.release(charges)
		return nil, err
	}
	localTerm := in.Terminal
	if localTerm == "" {
		localTerm = LocalTerminalName(g.JobID)
	}
	ctx, cancel := context.WithCancel(context.Background())
	j := &Job{
		e:         e,
		g:         g,
		in:        in,
		client:    client,
		dir:       resultDir,
		workDir:   workDir,
		localTerm: localTerm,
		charges:   charges,
		engineBin: bin,
		ctx:       ctx,
		cancel:    cancel,
		drainCh:   make(chan struct{}),
		done:      make(chan struct{}),
		started:   e.cfg.Now(),
		code:      -1,
		phase:     proto.PhaseFetching,
		logBuf:    boundedTailBuffer{max: e.cfg.MaxLogBytes},
	}
	// The engine's command, confined as this node promises, or a refusal:
	// never an unconfined start on a node that promised confinement.
	envList, envMap, err := j.buildWorkerEnv(filepath.Join(workDir, ".tmp"))
	if err == nil {
		j.env = envMap
		j.argv, err = e.cfg.Confinement.command(launchSpec{
			Engine: in.Engine, Argv: j.engineArgv(), Env: envList, Home: envMap["HOME"], WorkDir: workDir,
		})
	}
	if err != nil {
		cancel()
		e.release(charges)
		return nil, fmt.Errorf("%w: %w", heartbeat.ErrRefused, err)
	}
	go j.run()
	return j, nil
}

// Job is one active supervised `JobKind::Agent` lease implementing leases.Job,
// leases.Canceler, leases.PhaseProvider, and leases.Drainer.
type Job struct {
	e         *Executor
	g         *proto.Grant
	in        proto.AgentGrantInputs
	client    HerdrAPI
	dir       string
	workDir   string
	localTerm string
	charges   map[string]int64
	engineBin string            // agent_engines[engine] when the slot was reserved ("": PATH)
	argv      []string          // what spawn-hc starts: the engine, confined
	env       map[string]string // the engine's environment
	usage     *agentobs.UsageTailer

	ctx       context.Context
	cancel    context.CancelFunc
	drainOnce sync.Once
	drainCh   chan struct{}
	done      chan struct{}
	started   time.Time

	mu            sync.Mutex
	reason        string
	phase         proto.LeasePhase
	code          int
	drainDeadline time.Time
	herdrAddr     string
	herdrPID      int
	herdrStartID  string
	herdrExited   bool
	blindUntil    time.Time // blind deadline while spawn-hc is unreachable and the local process verified alive (zero: not blind)
	seq           uint64
	lastScreenDig string
	lastScreenTxt string
	latestKey     string
	nativeSessID  string
	logBuf        boundedTailBuffer
}

// Done closes once the job finishes, flushes events, and writes its result metadata.
func (j *Job) Done() <-chan struct{} { return j.done }

// Pgid returns 0 because agent subprocesses are owned inside detached spawn-hc PTYs;
// Cancel implements direct kill retries plus OS PID/process-group SIGTERM/SIGKILL fallback.
func (j *Job) Pgid() int { return 0 }

// ExitCode returns the final process exit status (-1 before finish or on abort).
func (j *Job) ExitCode() int {
	j.mu.Lock()
	defer j.mu.Unlock()
	return j.code
}

// Phase reports the current agent execution stage mapped to the closed wire enum.
func (j *Job) Phase() proto.LeasePhase {
	j.mu.Lock()
	defer j.mu.Unlock()
	return j.phase
}

func (j *Job) setPhase(p proto.LeasePhase) {
	j.mu.Lock()
	j.phase = p
	j.mu.Unlock()
}

func (j *Job) getReason() string {
	j.mu.Lock()
	defer j.mu.Unlock()
	return j.reason
}

// Cancel terminates the job for reason (fenced, self_fenced, revoked, drain_timeout).
func (j *Job) Cancel(reason string) {
	j.mu.Lock()
	if j.reason == "" {
		j.reason = reason
	}
	j.mu.Unlock()
	j.cancel()
	j.forceTerminate()
}

func (j *Job) forceTerminate() {
	j.mu.Lock()
	addr := j.herdrAddr
	pid := j.herdrPID
	startID := j.herdrStartID
	exited := j.herdrExited
	j.mu.Unlock()

	if exited {
		return
	}
	if addr != "" {
		for attempt := 0; attempt < 3; attempt++ {
			kCtx, kCancel := context.WithTimeout(context.Background(), 400*time.Millisecond)
			err := j.client.KillTerminal(kCtx, addr)
			kCancel()
			if err == nil {
				return
			}
			if attempt < 2 {
				time.Sleep(100 * time.Millisecond)
			}
		}
	}
	j.mu.Lock()
	exitedNow := j.herdrExited
	if j.herdrPID > 1 {
		pid = j.herdrPID
		startID = j.herdrStartID
	}
	j.mu.Unlock()
	if !exitedNow && pid > 1 && startID != "" {
		_ = j.e.cfg.KillProcessGroup(pid, startID, syscall.SIGTERM)
		time.Sleep(300 * time.Millisecond)
		_ = j.e.cfg.KillProcessGroup(pid, startID, syscall.SIGKILL)
	}
}

// RequestDrain initiates cooperative Epoch Drain so the agent winds down
// cleanly at a Turn boundary before deadline instead of aborting mid-Turn.
func (j *Job) RequestDrain(deadline time.Time) {
	j.drainOnce.Do(func() {
		j.mu.Lock()
		j.drainDeadline = deadline
		j.mu.Unlock()
		close(j.drainCh)
	})
}

func (j *Job) logf(format string, a ...any) {
	j.e.cfg.Logf("agent %s@%d: "+format, append([]any{j.g.JobID, j.g.LeaseEpoch}, a...)...)
}

func (j *Job) appendLog(line string) {
	if line == "" {
		return
	}
	j.mu.Lock()
	j.logBuf.Append(line)
	j.mu.Unlock()
}

func (j *Job) buildWorkerEnv(tmpDir string) ([]string, map[string]string, error) {
	envMap := map[string]string{
		"LANG":                 "C.UTF-8",
		"TERM":                 "xterm-256color",
		"SPAWN_AGENT_TERMINAL": j.localTerm,
		"SPAWN_AGENT_ENGINE":   j.in.Engine,
		"SPAWN_JOB_ID":         j.g.JobID,
		"SPAWN_JOB_EPOCH":      strconv.FormatUint(j.g.LeaseEpoch, 10),
		"TMPDIR":               tmpDir,
	}
	if j.e.cfg.Path != "" {
		envMap["PATH"] = j.e.cfg.Path
	} else if p := os.Getenv("PATH"); p != "" {
		envMap["PATH"] = p
	}
	if j.e.cfg.Home != "" {
		envMap["HOME"] = j.e.cfg.Home
	} else if h := os.Getenv("HOME"); h != "" {
		envMap["HOME"] = h
	}
	for k, v := range j.g.Env {
		envMap[k] = v
	}

	envList := make([]string, 0, len(envMap))
	keys := make([]string, 0, len(envMap))
	for k := range envMap {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		if envMap[k] != "" {
			envList = append(envList, k+"="+envMap[k])
		}
	}
	if err := CheckZeroDatabaseEnv(envList); err != nil {
		return nil, nil, err
	}
	return envList, envMap, nil
}

func (j *Job) engineArgv() []string {
	bin := j.engineBin
	if bin == "" {
		bin = j.in.Engine
	}
	args := []string{bin}
	if j.in.Model != "" {
		args = append(args, "--model", j.in.Model)
	}
	if j.in.ResumeNativeSessionID != "" {
		j.mu.Lock()
		j.nativeSessID = j.in.ResumeNativeSessionID
		j.mu.Unlock()
		args = append(args, "--resume", j.in.ResumeNativeSessionID)
	}
	return args
}

func (j *Job) emitObservation(fidelity, eventKind, summary string, origins []string, meta map[string]any) {
	if j.e.cfg.Pusher == nil {
		return
	}
	j.mu.Lock()
	j.seq++
	seq := j.seq
	ns := j.nativeSessID
	j.mu.Unlock()

	var metaRaw json.RawMessage
	if len(meta) > 0 {
		if b, err := json.Marshal(meta); err == nil {
			metaRaw = b
		}
	}
	ev, err := agentobs.BuildObservedEvent(agentobs.ObservationInput{
		BootID:          j.e.cfg.BootID,
		Terminal:        j.localTerm,
		Engine:          j.in.Engine,
		NativeSessionID: ns,
		Fidelity:        fidelity,
		Origins:         origins,
		EventKind:       eventKind,
		Summary:         summary,
		ObservedAtMs:    j.e.cfg.Now().UnixMilli(),
		Metadata:        metaRaw,
		Seq:             seq,
	})
	if err != nil {
		j.logf("build event: %v", err)
		return
	}
	if err := j.e.cfg.Pusher.Enqueue(j.localTerm, fidelity, ev.SourceEventID, ev); err != nil {
		j.logf("enqueue event: %v", err)
		return
	}
	j.mu.Lock()
	j.latestKey = ev.SourceEventID
	j.mu.Unlock()
}

// emitUsage queues one model_usage entry per record. The transcript names
// the native session, which a later grant resumes.
func (j *Job) emitUsage(recs []agentobs.UsageRecord) {
	for _, r := range recs {
		if r.NativeSessionID != "" {
			j.mu.Lock()
			j.nativeSessID = r.NativeSessionID
			j.mu.Unlock()
		}
		ev, err := agentobs.BuildModelUsageEvent(j.localTerm, j.in.Engine, r)
		if err != nil {
			j.logf("build model_usage: %v", err)
			continue
		}
		if err := j.e.cfg.Pusher.Enqueue(j.localTerm, agentobs.UsageFidelity, ev.SourceEventID, ev); err != nil {
			j.logf("enqueue model_usage: %v", err)
			continue
		}
		j.mu.Lock()
		j.latestKey = ev.SourceEventID
		j.mu.Unlock()
	}
}

func (j *Job) run() {
	defer func() {
		j.e.release(j.charges)
		close(j.done)
		r := j.getReason()
		if r != leases.KillFenced && r != leases.KillRevoked && r != leases.KillDrainTimeout {
			j.e.cfg.OnFinished(proto.JobEpoch{JobID: j.g.JobID, LeaseEpoch: j.g.LeaseEpoch})
		}
	}()

	_ = os.MkdirAll(filepath.Join(j.workDir, ".tmp"), 0o700)
	if j.e.cfg.Pusher != nil {
		// Before the engine starts: what its transcripts hold already was
		// reported by the run that wrote it.
		j.usage = agentobs.NewUsageTailer(j.in.Engine, j.env["HOME"], j.workDir, j.e.cfg.Now)
	}

	addr, err := j.client.RunTerminal(j.ctx, RunTerminalReq{
		Argv: j.argv,
		Cwd:  j.workDir,
		Cols: 200,
		Rows: 120,
		Labels: map[string]string{
			"spawn_job_id":   j.g.JobID,
			"spawn_terminal": j.localTerm,
			"spawn_engine":   j.in.Engine,
		},
		Env: j.env,
	})
	if err != nil {
		j.appendLog("spawn-hc terminal.run failed: " + err.Error())
		j.finishResult(nil, result.WrapSandboxFailed, nil)
		return
	}
	j.mu.Lock()
	j.herdrAddr = addr
	j.mu.Unlock()
	if j.ctx.Err() != nil {
		j.forceTerminate()
		j.finishResult(nil, "", nil)
		return
	}
	j.setPhase(proto.PhaseRunning)
	j.appendLog("started terminal " + addr + " (" + j.in.Engine + ")")
	j.emitObservation("control_only", "turn_started", "started "+j.in.Engine+" on "+j.localTerm, []string{"spawn_control"}, map[string]any{
		"job_id":      j.g.JobID,
		"lease_epoch": j.g.LeaseEpoch,
	})

	if j.in.InitialPrompt != "" {
		if err := j.client.SendText(j.ctx, addr, j.in.InitialPrompt); err != nil {
			j.appendLog("initial prompt send failed: " + err.Error())
		}
	}

	turnTimeout := DefaultTurnTimeout
	if j.g.TimeoutS > 0 {
		turnTimeout = time.Duration(j.g.TimeoutS) * time.Second
	} else if j.in.TurnTimeoutS > 0 {
		turnTimeout = time.Duration(j.in.TurnTimeoutS) * time.Second
	}
	turnTimer := time.NewTimer(turnTimeout)
	defer turnTimer.Stop()

	ticker := time.NewTicker(j.e.cfg.PollInterval)
	defer ticker.Stop()

	var (
		exitCode             *int
		wrapErr              string
		handoff              *result.AgentHandoff
		drainTimer           *time.Timer
		drainTimerC          <-chan time.Time
		consecutiveGetErrors int
		outage               = blindGuard{window: j.e.cfg.BlindWindow}
		blindWake            blindTimer
	)

	sampleTerminal := func() (done bool, code *int, aborted bool) {
		callCtx, cancelCall := j.blindCall(&outage)
		callStart := j.e.cfg.Now()
		info, err := j.client.GetTerminal(callCtx, addr)
		cancelCall()
		if err == nil && info.Alive && info.Exit == nil && info.PID <= 0 {
			err = errNoPID // definite: never clears strikes or an outage
		}
		if err != nil {
			if !j.herdrOutage(&outage, callStart, err) {
				return false, nil, false // blind: tolerated, no strike
			}
			consecutiveGetErrors++
			j.logf("terminal.get failed (%d/%d): %v", consecutiveGetErrors, j.e.cfg.MaxHerdrErrors, err)
			if consecutiveGetErrors >= j.e.cfg.MaxHerdrErrors {
				j.appendLog(fmt.Sprintf("spawn-hc unreachable after %d terminal.get failures: %v", consecutiveGetErrors, err))
				return true, nil, true
			}
			return false, nil, false
		}
		consecutiveGetErrors = 0
		j.herdrAnswered(&outage)
		if info.Alive && info.Exit == nil && info.PID > 1 {
			j.mu.Lock()
			needProbe := j.herdrPID != info.PID || j.herdrStartID == ""
			j.mu.Unlock()
			if needProbe {
				sid, ok := j.e.cfg.ProcessStartID(info.PID)
				j.mu.Lock()
				j.herdrPID = info.PID
				if ok {
					j.herdrStartID = sid
				} else {
					j.herdrStartID = ""
				}
				j.mu.Unlock()
			}
		}
		if txt, rerr := j.client.ReadTerminal(j.ctx, addr, 120); rerr == nil && txt != "" {
			dig := agentobs.DigestScreen(txt)
			j.mu.Lock()
			changed := dig != j.lastScreenDig
			var delta string
			if changed {
				delta = screenDelta(j.lastScreenTxt, txt)
				j.lastScreenDig = dig
				j.lastScreenTxt = txt
			}
			j.mu.Unlock()
			if changed {
				if delta != "" {
					j.appendLog(delta)
				}
				tailSummary := agentobs.TailUTF8(agentobs.RedactString(txt), agentobs.MaxSummaryBytes)
				j.emitObservation("screen_only", "output_delta", tailSummary, []string{"herdr_pty"}, map[string]any{
					"screen_digest": dig,
				})
			}
		}
		if !info.Alive || info.Exit != nil {
			j.mu.Lock()
			j.herdrExited = true
			j.mu.Unlock()
			c := 0
			if info.Exit != nil {
				c = *info.Exit
			}
			return true, &c, false
		}
		return false, nil, false
	}

	// poll samples the terminal once; it reports whether supervision ends.
	poll := func() bool {
		finished, c, aborted := sampleTerminal()
		if j.usage != nil {
			j.emitUsage(j.usage.Poll())
		}
		blindWake.arm(&outage, j.e.cfg.Now())
		if !finished {
			return false
		}
		if aborted {
			exitCode = nil
			wrapErr = result.WrapSandboxFailed
			j.forceTerminate()
			return true
		}
		exitCode = c
		if drainTimer != nil {
			drainTimer.Stop()
			j.mu.Lock()
			ns := j.nativeSessID
			lk := j.latestKey
			j.mu.Unlock()
			handoff = &result.AgentHandoff{
				HandoffReason:           "drain_completed",
				Terminal:                j.localTerm,
				Engine:                  j.in.Engine,
				NativeSessionID:         ns,
				WorkspaceSnapshotDigest: j.in.SnapshotDigest,
				LatestKey:               lk,
			}
		}
		return true
	}

loop:
	for {
		select {
		case <-j.ctx.Done():
			break loop

		case <-turnTimer.C:
			j.mu.Lock()
			if j.reason == "" {
				j.reason = "timed_out"
			}
			j.mu.Unlock()
			j.forceTerminate()
			break loop

		case <-j.drainCh:
			if drainTimer == nil {
				j.mu.Lock()
				dl := j.drainDeadline
				j.mu.Unlock()
				now := j.e.cfg.Now()
				rem := dl.Sub(now)
				wait := time.Duration(0)
				if rem > DefaultDrainCutoffReserve*2 {
					wait = rem - DefaultDrainCutoffReserve
				} else if rem > 200*time.Millisecond {
					wait = rem / 2
				}
				drainTimer = time.NewTimer(wait)
				drainTimerC = drainTimer.C
			}

		case <-drainTimerC:
			exitCode = nil
			wrapErr = result.WrapAgentDrained
			j.mu.Lock()
			ns := j.nativeSessID
			lk := j.latestKey
			j.mu.Unlock()
			j.emitObservation("control_only", "drain_handoff", "graceful epoch drain handoff", []string{"spawn_control"}, map[string]any{
				"handoff_reason": "drain",
			})
			handoff = &result.AgentHandoff{
				HandoffReason:           "drain",
				Terminal:                j.localTerm,
				Engine:                  j.in.Engine,
				NativeSessionID:         ns,
				WorkspaceSnapshotDigest: j.in.SnapshotDigest,
				LatestKey:               lk,
			}
			j.forceTerminate()
			break loop

		case <-ticker.C:
			if poll() {
				break loop
			}
		case <-blindWake.C: // the blind deadline: Blind ends, no strike; the next poll decides
			j.blindExpired(&outage)
			blindWake.stop()
		}
	}
	blindWake.stop()
	j.setBlind(time.Time{}) // supervision stopped: no longer riding anything out

	if drainTimer != nil {
		drainTimer.Stop()
	}

	j.setPhase(proto.PhaseCollecting)
	if j.usage != nil {
		j.emitUsage(j.usage.Drain()) // the run is over: its last message too
	}
	if j.e.cfg.Pusher != nil {
		flushCtx, flushCancel := context.WithTimeout(context.Background(), 3*time.Second)
		if err := j.e.cfg.Pusher.FlushTerminal(flushCtx, j.localTerm); err != nil && j.getReason() == "" {
			j.logf("flush events on finish: %v", err)
		}
		flushCancel()
		if handoff != nil {
			j.mu.Lock()
			handoff.LatestKey = j.latestKey
			j.mu.Unlock()
		}
	}
	j.finishResult(exitCode, wrapErr, handoff)
}

func (j *Job) finishResult(exitCode *int, wrapErr string, handoff *result.AgentHandoff) {
	j.mu.Lock()
	truncated := j.logBuf.truncated
	rawLog := string(j.logBuf.buf)
	j.mu.Unlock()

	logText := agentobs.RedactString(rawLog)
	if len(logText) > j.e.cfg.MaxLogBytes {
		logText = agentobs.TailUTF8(logText, j.e.cfg.MaxLogBytes)
		truncated = true
	}

	var logBytes int64
	var logHash string
	if logText == "" {
		info, err := result.WriteEmptyLog(j.dir)
		if err != nil {
			j.logf("empty log: %v", err)
			return
		}
		logBytes = info.Bytes
		logHash = info.SHA256
	} else {
		// Write <dir>/log matching result.Submitter contract and hash identically.
		logBytes = int64(len(logText))
		logHash = proto.SHA256Hex([]byte(logText))
		if err := os.WriteFile(filepath.Join(j.dir, "log"), []byte(logText), 0o600); err != nil {
			j.logf("write log: %v", err)
			return
		}
	}

	reason := j.getReason()
	elapsed := j.e.cfg.Now().Sub(j.started)
	if elapsed < 0 {
		elapsed = 0
	}
	// N1: upstream ResultMeta::validate enforces stdout_bytes <= log_bytes and slices log at stdout_bytes.
	meta := result.Meta{
		V:           1,
		JobID:       j.g.JobID,
		LeaseEpoch:  j.g.LeaseEpoch,
		ExitCode:    exitCode,
		TimedOut:    reason == "timed_out",
		SelfFenced:  reason == leases.KillSelfFenced,
		Seconds:     int64(elapsed / time.Second),
		StdoutBytes: logBytes,
		LogBytes:    logBytes,
		LogSHA256:   logHash,
		Truncated:   truncated,
		Env: &result.Env{
			Host: j.e.cfg.Host,
			Node: j.e.cfg.Node,
			Tier: j.e.cfg.Tier,
		},
		WrapperError: wrapErr,
		AgentHandoff: handoff,
	}
	line, err := meta.Marshal()
	if err != nil {
		j.logf("marshal meta: %v", err)
		return
	}
	if err := result.WriteMeta(j.dir, line); err != nil {
		j.logf("write meta: %v", err)
		return
	}
	j.mu.Lock()
	if exitCode != nil {
		j.code = *exitCode
	}
	j.mu.Unlock()
}
