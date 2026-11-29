package agentexec

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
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
	WorkRoot     string
	Host         string
	Node         string
	Tier         string
	BootID       string
	Capacities   map[string]int64
	Engines      map[string]string // optional explicit binary per engine
	AgentSandbox string            // "", "none", "bwrap", "sandbox-exec"
	Path         string
	Home         string
	PollInterval time.Duration

	HerdrSocket string
	Herdr       HerdrAPI // optional injected client (tests)
	Pusher      *agentobs.Pusher
	Cursors     *agentobs.CursorStore

	Logf       func(format string, a ...any)
	Now        func() time.Time
	OnFinished func(proto.JobEpoch)
}

// Executor launches and supervises `JobKind::Agent` leases via `spawn-hc`.
type Executor struct {
	cfg Config

	mu         sync.Mutex
	capacities map[string]int64
	used       map[string]int64
}

// New constructs a new Agent Executor.
func New(cfg Config) (*Executor, error) {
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
	caps := make(map[string]int64, len(cfg.Capacities))
	for k, v := range cfg.Capacities {
		caps[k] = v
	}
	return &Executor{
		cfg:        cfg,
		capacities: caps,
		used:       map[string]int64{},
	}, nil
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
	}
	return NewHerdrClient(sock), nil
}

func (e *Executor) reserve(cost map[string]int64, engine string) (map[string]int64, error) {
	charges := make(map[string]int64)
	if len(cost) > 0 {
		for k, v := range cost {
			if v > 0 {
				charges[k] = v
			}
		}
	} else {
		eKey := "agent_" + engine
		e.mu.Lock()
		_, hasEnginePool := e.capacities[eKey]
		e.mu.Unlock()
		if hasEnginePool {
			charges[eKey] = 1
		} else {
			charges["agent_session"] = 1
		}
	}

	e.mu.Lock()
	defer e.mu.Unlock()
	for k, need := range charges {
		total, ok := e.capacities[k]
		if !ok || total <= 0 || e.used[k]+need > total {
			return nil, fmt.Errorf("%w: no free slot in %s", heartbeat.ErrRefused, k)
		}
	}
	for k, need := range charges {
		e.used[k] += need
	}
	return charges, nil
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

// Start validates an agent grant, reserves its pool slot, and starts its supervision goroutine.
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
	client, err := e.herdrClient()
	if err != nil {
		return nil, fmt.Errorf("%w: %v", heartbeat.ErrRefused, err)
	}
	charges, err := e.reserve(g.Cost, in.Engine)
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
		localTerm: localTerm,
		charges:   charges,
		ctx:       ctx,
		cancel:    cancel,
		drainCh:   make(chan struct{}),
		done:      make(chan struct{}),
		started:   e.cfg.Now(),
		code:      -1,
		phase:     "starting",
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
	localTerm string
	charges   map[string]int64

	ctx       context.Context
	cancel    context.CancelFunc
	drainOnce sync.Once
	drainCh   chan struct{}
	done      chan struct{}
	started   time.Time

	mu            sync.Mutex
	reason        string
	phase         string
	code          int
	drainDeadline time.Time
	herdrAddr     string
	seq           uint64
	lastScreenDig string
	latestKey     string
	transcriptOff int64
	nativeSessID  string
	stdout        strings.Builder
}

// Done closes once the job finishes, flushes events, and writes its result metadata.
func (j *Job) Done() <-chan struct{} { return j.done }

// Pgid returns 0 because agent subprocesses are owned inside detached spawn-hc PTYs.
func (j *Job) Pgid() int { return 0 }

// ExitCode returns the final process exit status (-1 before finish or on abort).
func (j *Job) ExitCode() int {
	j.mu.Lock()
	defer j.mu.Unlock()
	return j.code
}

// Phase reports the current agent execution stage for BeatLease telemetry.
func (j *Job) Phase() string {
	j.mu.Lock()
	defer j.mu.Unlock()
	return j.phase
}

func (j *Job) setPhase(p string) {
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
	addr := j.herdrAddr
	j.mu.Unlock()
	j.cancel()
	if addr != "" {
		kCtx, kCancel := context.WithTimeout(context.Background(), 2*time.Second)
		_ = j.client.KillTerminal(kCtx, addr)
		kCancel()
	}
}

// RequestDrain initiates cooperative Epoch Drain so the agent finishes or hands off
// cleanly before deadline instead of aborting mid-Turn.
func (j *Job) RequestDrain(deadline time.Time) {
	j.drainOnce.Do(func() {
		j.mu.Lock()
		j.drainDeadline = deadline
		j.phase = "draining"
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
	j.stdout.WriteString(line)
	if !strings.HasSuffix(line, "\n") {
		j.stdout.WriteByte('\n')
	}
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

func (j *Job) resolveWorkDir() (string, error) {
	if j.in.WorkingDir != "" {
		abs, err := filepath.Abs(j.in.WorkingDir)
		if err != nil {
			return "", err
		}
		if err := os.MkdirAll(abs, 0o700); err != nil {
			return "", err
		}
		return abs, nil
	}
	base := j.e.cfg.WorkRoot
	if base == "" {
		base = filepath.Join(os.TempDir(), "spawn-agent-work")
	}
	wd := filepath.Join(base, j.g.JobID+"."+strconv.FormatUint(j.g.LeaseEpoch, 10))
	if err := os.MkdirAll(wd, 0o700); err != nil {
		return "", err
	}
	return wd, nil
}

func (j *Job) engineArgv(workDir string) []string {
	bin := j.e.cfg.Engines[j.in.Engine]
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
	switch j.e.cfg.AgentSandbox {
	case "bwrap":
		if runtime.GOOS == "linux" {
			wrapped := []string{"bwrap", "--dev", "/dev", "--proc", "/proc", "--bind", workDir, workDir, "--"}
			return append(wrapped, args...)
		}
	case "sandbox-exec":
		if runtime.GOOS == "darwin" {
			profile := `(version 1)(allow default)`
			wrapped := []string{"sandbox-exec", "-p", profile}
			return append(wrapped, args...)
		}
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

func (j *Job) run() {
	defer func() {
		j.e.release(j.charges)
		close(j.done)
		r := j.getReason()
		if r != leases.KillFenced && r != leases.KillRevoked && r != leases.KillDrainTimeout {
			j.e.cfg.OnFinished(proto.JobEpoch{JobID: j.g.JobID, LeaseEpoch: j.g.LeaseEpoch})
		}
	}()

	workDir, err := j.resolveWorkDir()
	if err != nil {
		j.appendLog("workdir error: " + err.Error())
		j.finishResult(nil, result.WrapSandboxFailed, nil)
		return
	}
	tmpDir := filepath.Join(workDir, ".tmp")
	_ = os.MkdirAll(tmpDir, 0o700)
	_, envMap, err := j.buildWorkerEnv(tmpDir)
	if err != nil {
		j.appendLog("env error: " + err.Error())
		j.finishResult(nil, result.WrapSandboxFailed, nil)
		return
	}

	argv := j.engineArgv(workDir)
	addr, err := j.client.RunTerminal(j.ctx, RunTerminalReq{
		Argv: argv,
		Cwd:  workDir,
		Cols: 200,
		Rows: 120,
		Labels: map[string]string{
			"spawn_job_id":   j.g.JobID,
			"spawn_terminal": j.localTerm,
			"spawn_engine":   j.in.Engine,
		},
		Env: envMap,
	})
	if err != nil {
		j.appendLog("spawn-hc terminal.run failed: " + err.Error())
		j.finishResult(nil, result.WrapSandboxFailed, nil)
		return
	}
	j.mu.Lock()
	j.herdrAddr = addr
	j.mu.Unlock()
	j.setPhase("running_turn")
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

	var exitCode *int
	var handoff *result.AgentHandoff
	var drainTimer *time.Timer
	var drainTimerC <-chan time.Time

	sampleTerminal := func() (done bool, code *int) {
		info, err := j.client.GetTerminal(j.ctx, addr)
		if err == nil {
			if txt, rerr := j.client.ReadTerminal(j.ctx, addr, 120); rerr == nil && txt != "" {
				dig := agentobs.DigestScreen(txt)
				j.mu.Lock()
				changed := dig != j.lastScreenDig
				if changed {
					j.lastScreenDig = dig
				}
				j.mu.Unlock()
				if changed {
					j.appendLog(txt)
					j.emitObservation("screen_only", "output_delta", txt, []string{"herdr_pty"}, map[string]any{
						"screen_digest": dig,
					})
				}
			}
			if !info.Alive || info.Exit != nil {
				c := 0
				if info.Exit != nil {
					c = *info.Exit
				}
				return true, &c
			}
		}
		return false, nil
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
			kCtx, kCancel := context.WithTimeout(context.Background(), 2*time.Second)
			_ = j.client.KillTerminal(kCtx, addr)
			kCancel()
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
			zero := 0
			exitCode = &zero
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
			kCtx, kCancel := context.WithTimeout(context.Background(), 2*time.Second)
			_ = j.client.KillTerminal(kCtx, addr)
			kCancel()
			break loop

		case <-ticker.C:
			if finished, c := sampleTerminal(); finished {
				exitCode = c
				if drainTimer != nil {
					drainTimer.Stop()
					j.mu.Lock()
					ns := j.nativeSessID
					lk := j.latestKey
					j.mu.Unlock()
					handoff = &result.AgentHandoff{
						HandoffReason:           "drain",
						Terminal:                j.localTerm,
						Engine:                  j.in.Engine,
						NativeSessionID:         ns,
						WorkspaceSnapshotDigest: j.in.SnapshotDigest,
						LatestKey:               lk,
					}
				}
				break loop
			}
		}
	}

	if drainTimer != nil {
		drainTimer.Stop()
	}

	j.setPhase("flushing_events")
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
	j.finishResult(exitCode, "", handoff)
}

func (j *Job) finishResult(exitCode *int, wrapErr string, handoff *result.AgentHandoff) {
	j.mu.Lock()
	rawLog := j.stdout.String()
	j.mu.Unlock()
	logText := agentobs.RedactString(rawLog)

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
		if int64(len(logText)) > proto.MaxResultLog {
			logText = logText[len(logText)-proto.MaxResultLog:]
			logBytes = int64(len(logText))
		}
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
