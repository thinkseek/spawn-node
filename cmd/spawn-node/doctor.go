package main

import (
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"

	"github.com/thinkseek/spawn-node/agentbackend"
	"github.com/thinkseek/spawn-node/agentbackend/builtins"
	"github.com/thinkseek/spawn-node/agentexec"
	"github.com/thinkseek/spawn-node/enroll"
	"github.com/thinkseek/spawn-node/executor"
	"github.com/thinkseek/spawn-node/identity"
	"github.com/thinkseek/spawn-node/internal/buildinfo"
	d6cas "github.com/thinkseek/spawn-node/internal/cas"
	"github.com/thinkseek/spawn-node/internal/daemon"
	"github.com/thinkseek/spawn-node/internal/gatetoolchain"
	"github.com/thinkseek/spawn-node/proto"
	"github.com/thinkseek/spawn-node/sandbox"
	"github.com/thinkseek/spawn-node/spec"
)

func init() {
	commands["doctor"] = cmdDoctor
	commands["status"] = cmdStatus
	commands["toolchain"] = cmdToolchain
	extraUsage = append(extraUsage, `
  spawn-node status [--root <dir>] [--cas <dir>] [--config <file>] [--keep-agent-socket <path>] [--json]
      Read-only summary of buildinfo, zero-DB boundary, sandbox capabilities,
      d6-cas-v1 store state, storage (disks, memory, root-disk advisory,
      readiness floors), and optional M2 gate config readiness.
  spawn-node doctor [--root <dir>] [--cas <dir>] [--config <file>] [--keep-agent-socket <path>] [--json] [--strict] [--live-probe]
      Read-only diagnostics including bwrap probe, zero-DB check, CAS layout,
      storage readiness, M2 gate readiness checks, and the advisory Linux OOM
      order (oom_protection); exits 1 under --strict when unhealthy. The
      opt-in --live-probe runs the loopback-only engine/schema and egress-leak
      probe (never part of run/heartbeat/dispatch).
  spawn-node toolchain sync --config <file> [--root <dir>] [--json]
      Ensure, verify, probe, and atomically activate the configured gate_toolchain bundle.
  spawn-node toolchain doctor --config <file> [--root <dir>] [--json]
      Read-only inspection and live bwrap/PG16 health probe of the configured gate_toolchain bundle.
`)
}

type buildReport struct {
	Version   string `json:"version"`
	BuildSHA  string `json:"build_sha"`
	GoVersion string `json:"go_version"`
	GOOS      string `json:"goos"`
	GOARCH    string `json:"goarch"`
}

type zeroDBEnvReport struct {
	OK            bool     `json:"ok"`
	ForbiddenVars []string `json:"forbidden_vars,omitempty"`
}

type bwrapReport struct {
	Found    bool   `json:"found"`
	Path     string `json:"path,omitempty"`
	Version  string `json:"version,omitempty"`
	Probed   bool   `json:"probed"`
	Runnable bool   `json:"runnable"`
	Error    string `json:"error,omitempty"`
}

type sandboxReport struct {
	NamespaceSupported bool        `json:"namespace_supported"`
	Bwrap              bwrapReport `json:"bwrap"`
}

type toolCheck struct {
	Found    bool   `json:"found"`
	Required bool   `json:"required"`
	Path     string `json:"path,omitempty"`
	Error    string `json:"error,omitempty"`
}

type enrolledFilesReport struct {
	StateDirExists     bool `json:"state_dir_exists"`
	NodeKeyExists      bool `json:"node_key_exists"`
	PrimaryPubExists   bool `json:"primary_pub_exists"`
	EnrolledSpecExists bool `json:"enrolled_spec_exists"`
}

type gateReadinessReport struct {
	ConfigPath          string                       `json:"config_path"`
	SandboxMode         string                       `json:"sandbox_mode"`
	WorkRoot            string                       `json:"work_root"`
	WorkRootOK          bool                         `json:"work_root_ok"`
	GatePGBin           string                       `json:"gate_pg_bin"`
	GatePGOK            bool                         `json:"gate_pg_ok"`
	GatePGMissing       []string                     `json:"gate_pg_missing,omitempty"`
	Tools               map[string]toolCheck         `json:"tools"`
	ForbidReadableCount int                          `json:"forbid_readable_count"`
	ForbidReadableOK    bool                         `json:"forbid_readable_ok"`
	TmpfsBudgetMB       int64                        `json:"tmpfs_budget_mb"`
	TmpfsBudgetSource   string                       `json:"tmpfs_budget_source"` // config, enrolled or unset
	GateCapMB           int64                        `json:"gate_cap_mb"`
	GateCapSource       string                       `json:"gate_cap_source"` // config or auto
	MinFreeGB           int64                        `json:"min_free_gb"`
	F4BudgetOK          bool                         `json:"f4_budget_ok"`
	Enrolled            enrolledFilesReport          `json:"enrolled"`
	Holds               map[string]string            `json:"holds,omitempty"`
	CapacitiesTotal     map[string]int64             `json:"capacities_total,omitempty"`
	Toolchain           *gatetoolchain.InspectReport `json:"toolchain,omitempty"`
	Ready               bool                         `json:"ready"`
	Issues              []string                     `json:"issues,omitempty"`
}

type agentReadinessReport struct {
	Herdr           agentexec.HerdrProbeResult             `json:"herdr"`
	Engines         map[string]agentexec.EngineProbeResult `json:"engines,omitempty"`
	ReadyEngines    []string                               `json:"ready_engines,omitempty"`
	DegradedEngines []string                               `json:"degraded_engines,omitempty"`
	Ready           bool                                   `json:"ready"`
	Issues          []string                               `json:"issues,omitempty"`
}

type keepAgentReport struct {
	Socket string `json:"socket"`
	State  string `json:"state"` // "connected", "blind", or "down"
	Epoch  uint64 `json:"epoch,omitempty"`
	Error  string `json:"error,omitempty"`
}

type diagnosticReport struct {
	Mode           string                        `json:"mode"`
	Root           string                        `json:"root"`
	StateDirExists bool                          `json:"state_dir_exists"`
	ZeroDBEnv      zeroDBEnvReport               `json:"zero_db_env"`
	Build          buildReport                   `json:"build"`
	Sandbox        sandboxReport                 `json:"sandbox"`
	CAS            d6cas.InspectReport           `json:"cas"`
	Storage        *storageReport                `json:"storage"`
	Telemetry      *daemon.NodeTelemetry         `json:"telemetry,omitempty"`
	KeepAgent      *keepAgentReport              `json:"keep_agent,omitempty"`
	GateReadiness  *gateReadinessReport          `json:"gate_readiness,omitempty"`
	AgentReadiness *agentReadinessReport         `json:"agent_readiness,omitempty"`
	Backends       []agentbackend.Descriptor     `json:"backends,omitempty"`
	GuardianPool   *agentexec.GuardianPoolReport `json:"guardian_pool,omitempty"`
	// TmpfsBudgetIssue: the effective tmpfs_budget_mb (config over the
	// enrolled spec) is out of range, so the daemon would refuse to start,
	// gate or no gate.
	TmpfsBudgetIssue string `json:"tmpfs_budget_issue,omitempty"`
	// OomProtection (doctor only) is advisory: it never makes the node
	// unhealthy.
	OomProtection *OomProtectionVerdict `json:"oom_protection,omitempty"`
	// LiveProbe is present only when --live-probe was explicitly passed.
	LiveProbe *agentexec.LiveProbeResult `json:"live_probe,omitempty"`
	Healthy   bool                       `json:"healthy"`
}

// Probe hooks overridden in unit tests for deterministic platform/agent scenarios.
var (
	probeBwrap            = defaultProbeBwrap
	probeSandboxSupported = sandbox.Supported
	probeHerdr            = agentexec.ProbeHerdr
	probeEngine           = agentexec.ProbeEngine
	probeKeepAgent        = defaultProbeKeepAgent
)

func cmdStatus(args []string, _ io.Reader, stdout, stderr io.Writer) int {
	return runDiagnostic("status", false, args, stdout, stderr)
}

func cmdDoctor(args []string, _ io.Reader, stdout, stderr io.Writer) int {
	return runDiagnostic("doctor", true, args, stdout, stderr)
}

func runDiagnostic(mode string, allowStrict bool, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet(mode, flag.ContinueOnError)
	fs.SetOutput(stderr)
	root := fs.String("root", "", "state root (default $HOME/.spawn-node)")
	casRoot := fs.String("cas", "", "CAS root directory (default <root>/cas)")
	configPath := fs.String("config", "", "optional node config JSON for read-only M2 gate readiness audit")
	keepAgentSocketFlag := fs.String("keep-agent-socket", "", "optional local keep-agent Unix socket path (or SPAWN_KEEP_AGENT_SOCKET)")
	asJSON := fs.Bool("json", false, "emit JSON report")
	var strict *bool
	if allowStrict {
		strict = fs.Bool("strict", false, "exit non-zero if unhealthy")
	}
	var liveProbe *bool
	if mode == "doctor" {
		liveProbe = fs.Bool("live-probe", false, "run opt-in loopback engine/schema and egress-leak probe")
	}
	if err := fs.Parse(args); err != nil {
		return exitUsage
	}
	if fs.NArg() != 0 {
		fmt.Fprintf(stderr, "spawn-node %s: unexpected positional arguments\n", mode)
		return exitUsage
	}

	dir, err := rootDir(*root)
	if err != nil {
		fmt.Fprintf(stderr, "spawn-node %s: %v\n", mode, err)
		return exitFailure
	}
	var cfg *daemon.Config
	var cfgAbs string
	if *configPath != "" {
		cfgAbs = *configPath
		if abs, aerr := filepath.Abs(cfgAbs); aerr == nil {
			cfgAbs = abs
		}
		cfg, err = daemon.LoadConfig(cfgAbs)
		if err != nil {
			fmt.Fprintf(stderr, "spawn-node %s: %v\n", mode, err)
			return exitFailure
		}
	}
	casDir := *casRoot
	if casDir == "" {
		casDir = filepath.Join(dir, "cas")
	} else if abs, aerr := filepath.Abs(casDir); aerr == nil {
		casDir = abs
	}

	stateDir := filepath.Join(dir, "state")
	var stateExists bool
	if stFI, serr := os.Lstat(stateDir); serr == nil && stFI.Mode()&os.ModeSymlink == 0 && stFI.IsDir() {
		stateExists = true
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	forbiddenVars := daemon.ForbiddenDatabaseEnvVars(os.Environ())
	zeroDB := zeroDBEnvReport{
		OK:            len(forbiddenVars) == 0,
		ForbiddenVars: forbiddenVars,
	}

	nsSupported := probeSandboxSupported()
	bwrapRes := probeBwrap(ctx, mode == "doctor")
	if !bwrapRes.Found && cfg != nil {
		if effGatePath, _, _, _ := cfg.EffectiveGatePaths(dir); effGatePath != "" {
			if alt := probeBwrapInPath(ctx, mode == "doctor", effGatePath); alt.Found {
				bwrapRes = alt
			}
		}
	}
	casRes := d6cas.Inspect(casDir)

	var tel *daemon.NodeTelemetry
	if stateExists {
		if t, terr := daemon.ReadNodeTelemetry(dir); terr == nil && t != nil {
			tel = t
		}
	}

	var readiness *gateReadinessReport
	var agentReadiness *agentReadinessReport
	var keepReport *keepAgentReport
	tmpfsIssue := tmpfsBudgetIssue(cfg, stateDir) // with or without --config
	baseSpec := loadEffectiveBaseSpec(stateDir, cfg)
	keepSock, keepRoutes, zeroKeep := daemon.EffectiveKeep(*keepAgentSocketFlag, os.Getenv("SPAWN_KEEP_AGENT_SOCKET"), cfg, baseSpec)
	if keepSock != "" {
		keepReport = probeKeepAgent(ctx, keepSock)
	}
	if cfg != nil {
		hasGate, hasAgent := doctorScopes(cfg, stateDir)
		if hasGate {
			readiness = evaluateGateReadiness(cfgAbs, cfg, dir, stateDir, stateExists, nsSupported, bwrapRes)
		}
		if hasAgent {
			agentReadiness = evaluateAgentReadiness(ctx, cfg)
			if len(keepRoutes) > 0 && keepReport == nil {
				agentReadiness.Issues = append(agentReadiness.Issues, "keep_routes configured without keep_agent_socket")
				sort.Strings(agentReadiness.Issues)
				agentReadiness.Ready = false
			} else if len(keepRoutes) > 0 && keepReport != nil && keepReport.State == "down" {
				errMsg := keepReport.Error
				if errMsg == "" {
					errMsg = "down"
				}
				agentReadiness.Issues = append(agentReadiness.Issues, "keep-agent down: "+errMsg)
				sort.Strings(agentReadiness.Issues)
				agentReadiness.Ready = false
			}
		}
		if cfg.Guardian != nil {
			if gerr := agentexec.ValidateGuardianConfigForNode(cfg.Guardian, zeroKeep); gerr != nil {
				if agentReadiness == nil {
					agentReadiness = &agentReadinessReport{}
				}
				agentReadiness.Issues = append(agentReadiness.Issues, "guardian: "+gerr.Error())
				sort.Strings(agentReadiness.Issues)
				agentReadiness.Ready = false
			}
		}
	}

	storage := evaluateStorage(dir, casDir, cfg)

	var healthy bool
	if cfg != nil && agentReadiness != nil && readiness == nil {
		healthy = zeroDB.OK && casRes.Healthy && agentReadiness.Ready
	} else {
		healthy = zeroDB.OK && casRes.Healthy && (nsSupported || bwrapRes.Runnable)
		if readiness != nil {
			healthy = healthy && readiness.Ready
		}
		if agentReadiness != nil {
			healthy = healthy && agentReadiness.Ready
		}
	}
	healthy = healthy && storage.Ready && tmpfsIssue == ""
	if tel != nil && len(tel.AgentFaults) > 0 {
		healthy = false // agents whose exit was never confirmed hold capacity
	}

	var guardianPool *agentexec.GuardianPoolReport
	if cfg != nil && cfg.Guardian != nil {
		gatePath, _, _, _ := cfg.EffectiveGatePaths(dir)
		guardianPool = agentexec.BuildGuardianPoolReport(cfg.Guardian, cfg.AgentEngines, cfg.AgentEngineModels, cfg.AgentEngineHomes, gatePath, zeroKeep)
	}
	var liveReport *agentexec.LiveProbeResult
	if liveProbe != nil && *liveProbe {
		liveReport = runDoctorLiveProbe(cfg)
	}

	rep := diagnosticReport{
		Mode:           mode,
		Root:           dir,
		StateDirExists: stateExists,
		ZeroDBEnv:      zeroDB,
		Build: buildReport{
			Version:   buildinfo.Version,
			BuildSHA:  buildinfo.SHA(),
			GoVersion: runtime.Version(),
			GOOS:      runtime.GOOS,
			GOARCH:    runtime.GOARCH,
		},
		Sandbox: sandboxReport{
			NamespaceSupported: nsSupported,
			Bwrap:              bwrapRes,
		},
		CAS:              casRes,
		Storage:          storage,
		Telemetry:        tel,
		KeepAgent:        keepReport,
		GateReadiness:    readiness,
		AgentReadiness:   agentReadiness,
		Backends:         certifiedBackendDescriptors(),
		GuardianPool:     guardianPool,
		LiveProbe:        liveReport,
		Healthy:          healthy,
		TmpfsBudgetIssue: tmpfsIssue,
	}
	if mode == "doctor" {
		v := evaluateOomProtection(ctx)
		rep.OomProtection = &v
	}

	if *asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(rep); err != nil {
			fmt.Fprintf(stderr, "spawn-node %s: %v\n", mode, err)
			return exitFailure
		}
	} else {
		writeDiagnosticText(stdout, rep)
	}

	if strict != nil && *strict && (!rep.Healthy || liveProbeFailed(liveReport)) {
		return exitFailure
	}
	return exitOK
}

func liveProbeFailed(rep *agentexec.LiveProbeResult) bool {
	return rep != nil && rep.Status == agentexec.LiveProbeStatusFail
}

func loadEffectiveBaseSpec(stateDir string, cfg *daemon.Config) *spec.Spec {
	enrolled, err := readEnrolledSpec(stateDir)
	if err != nil || enrolled == nil {
		return nil
	}
	c := cfg
	if c == nil {
		c = &daemon.Config{}
	}
	base, err := daemon.BaseSpec(enrolled, c)
	if err != nil {
		return nil
	}
	return base
}

func evaluateGateReadiness(cfgPath string, cfg *daemon.Config, rootDir, stateDir string, stateExists, nsSupported bool, bwrapRes bwrapReport) *gateReadinessReport {
	sandboxMode := cfg.Sandbox
	if sandboxMode == "" {
		sandboxMode = "namespace"
	}
	workRoot := cfg.WorkRoot
	if workRoot == "" {
		workRoot = rootDir
	}
	gatePath, pgBin, _, gitQuery := cfg.EffectiveGatePaths(rootDir)
	if pgBin == "" {
		pgBin = executor.DefaultGatePGBin
	}
	tmpfsBudgetMB, tmpfsSource, gateOffered, _ := resolveTmpfsBudget(cfg, stateDir) // an unreadable spec: tmpfsBudgetIssue
	gateCapMB := cfg.GateCapMB
	gateCapSource := "config"
	if gateCapMB == 0 {
		gateCapMB = executor.AutoGateCapMB(tmpfsBudgetMB)
		gateCapSource = "auto"
	}
	minFreeGB := cfg.MinFreeGB
	if minFreeGB == 0 {
		minFreeGB = executor.DefaultMinFreeGB
	}

	rep := &gateReadinessReport{
		ConfigPath:          cfgPath,
		SandboxMode:         sandboxMode,
		WorkRoot:            workRoot,
		GatePGBin:           pgBin,
		Tools:               make(map[string]toolCheck),
		ForbidReadableCount: len(cfg.ForbidReadablePaths),
		ForbidReadableOK:    true,
		TmpfsBudgetMB:       tmpfsBudgetMB,
		TmpfsBudgetSource:   tmpfsSource,
		GateCapMB:           gateCapMB,
		GateCapSource:       gateCapSource,
		MinFreeGB:           minFreeGB,
		Enrolled: enrolledFilesReport{
			StateDirExists:     stateExists,
			NodeKeyExists:      plainRegularNonEmpty(filepath.Join(stateDir, identity.KeyFile)),
			PrimaryPubExists:   plainRegularNonEmpty(filepath.Join(stateDir, identity.PrimaryPubFile)),
			EnrolledSpecExists: plainRegularNonEmpty(filepath.Join(stateDir, enroll.SpecFile)),
		},
	}
	if len(cfg.Holds) > 0 {
		rep.Holds = make(map[string]string, len(cfg.Holds))
		for k, v := range cfg.Holds {
			rep.Holds[k] = v
		}
	}
	if len(cfg.Capacities) > 0 {
		rep.CapacitiesTotal = make(map[string]int64, len(cfg.Capacities))
		for _, kv := range cfg.Capacities {
			rep.CapacitiesTotal[kv.K] = kv.V
		}
	}

	if sandboxMode != "namespace" {
		rep.Issues = append(rep.Issues, fmt.Sprintf("sandbox mode %q is not isolated namespace mode", sandboxMode))
	} else if !nsSupported && !bwrapRes.Runnable {
		rep.Issues = append(rep.Issues, "namespace isolation unavailable")
	}

	if !filepath.IsAbs(workRoot) || filepath.Clean(workRoot) != workRoot {
		rep.Issues = append(rep.Issues, fmt.Sprintf("work_root %q must be clean and absolute", workRoot))
	} else if fi, err := os.Lstat(workRoot); err != nil || fi.Mode()&os.ModeSymlink != 0 || !fi.IsDir() {
		rep.Issues = append(rep.Issues, fmt.Sprintf("work_root %q is not an existing plain directory", workRoot))
	} else {
		rep.WorkRootOK = true
	}

	if !filepath.IsAbs(pgBin) {
		rep.Issues = append(rep.Issues, fmt.Sprintf("gate_pg_bin %q is not absolute", pgBin))
	} else if fi, err := os.Stat(pgBin); err != nil || !fi.IsDir() {
		rep.Issues = append(rep.Issues, fmt.Sprintf("gate_pg_bin %q directory missing", pgBin))
	} else {
		for _, bin := range []string{"initdb", "pg_ctl", "postgres", "psql", "createdb", "dropdb"} {
			if !isExecutableFile(filepath.Join(pgBin, bin)) {
				rep.GatePGMissing = append(rep.GatePGMissing, bin)
			}
		}
		if len(rep.GatePGMissing) == 0 {
			rep.GatePGOK = true
		} else {
			rep.Issues = append(rep.Issues, fmt.Sprintf("gate_pg_bin missing executable(s): %s", strings.Join(rep.GatePGMissing, ", ")))
		}
	}

	for _, p := range cfg.ForbidReadablePaths {
		if !filepath.IsAbs(p) || filepath.Clean(p) != p || p == "/" {
			rep.ForbidReadableOK = false
			rep.Issues = append(rep.Issues, fmt.Sprintf("invalid forbid_readable_paths entry %q", p))
		}
	}

	// The same overflow-safe comparison as the executor and a reload.
	rep.F4BudgetOK = minFreeGB >= 0 && gateCapMB > 0 && !executor.FloorOverCap(minFreeGB, gateCapMB)
	if !rep.F4BudgetOK {
		rep.Issues = append(rep.Issues, fmt.Sprintf("invalid F4 budget: min_free_gb=%d gate_cap_mb=%d", minFreeGB, gateCapMB))
	}
	switch {
	case tmpfsSource == "unset":
	case daemon.CheckTmpfsBudget(tmpfsBudgetMB) != nil:
		rep.F4BudgetOK = false
		rep.Issues = append(rep.Issues, fmt.Sprintf("tmpfs_budget_mb=%d is out of bounds (0 to %d)", tmpfsBudgetMB, int64(proto.MaxTmpfsBudgetMB)))
	case tmpfsBudgetMB == 0 && gateOffered:
		// 0 disables tmpfs reservations: every gate grant is refused.
		rep.F4BudgetOK = false
		rep.Issues = append(rep.Issues, "tmpfs_budget_mb=0 disables tmpfs reservations while gate_sandbox is offered: no gate can run")
	case tmpfsBudgetMB > 0 && gateCapMB > tmpfsBudgetMB:
		rep.F4BudgetOK = false
		rep.Issues = append(rep.Issues, fmt.Sprintf("gate_cap_mb=%d exceeds tmpfs_budget_mb=%d", gateCapMB, tmpfsBudgetMB))
	}

	if !rep.Enrolled.StateDirExists || !rep.Enrolled.NodeKeyExists || !rep.Enrolled.PrimaryPubExists || !rep.Enrolled.EnrolledSpecExists {
		rep.Issues = append(rep.Issues, "node enrollment state files incomplete")
	}

	searchPath := gatePath
	if searchPath == "" {
		searchPath = os.Getenv("PATH")
	}
	if gitQuery == "" {
		gitQuery = "git"
	}
	for _, spec := range []struct {
		name     string
		query    string
		required bool
	}{
		{"sh", "sh", true},
		{"git", gitQuery, true},
		{"bwrap", "bwrap", true},
		{"cargo", "cargo", true},
		{"rustc", "rustc", true},
		{"rustdoc", "rustdoc", false},
		{"node", "node", false},
		{"pnpm", "pnpm", false},
	} {
		path, found := lookPathInList(spec.query, searchPath)
		tc := toolCheck{Found: found, Required: spec.required, Path: path}
		if !found {
			tc.Error = fmt.Sprintf("%s not found in gate_path/PATH", spec.query)
			if spec.required {
				rep.Issues = append(rep.Issues, tc.Error)
			}
		}
		rep.Tools[spec.name] = tc
	}

	if sp := cfg.GateToolchainSpec(); sp != nil {
		tc := gatetoolchain.QuickInspectActive(*sp, rootDir)
		rep.Toolchain = tc
		rep.Issues = append(rep.Issues, tc.Issues...)
	}

	sort.Strings(rep.Issues)
	rep.Ready = len(rep.Issues) == 0
	return rep
}

// enrolledSpecLimit bounds the read of state/spec.json: the protocol's
// spec body cap (64 KiB); a variable so tests can lower it.
var enrolledSpecLimit int64 = proto.MaxSpecBody

// readOpenedSpec reads an opened state/spec.json: it must be a regular
// file (checked on the open file, so a swap after the open cannot change
// what is read) of at most enrolledSpecLimit bytes.
func readOpenedSpec(f *os.File) ([]byte, error) {
	fi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("state/%s is not a regular file (%s)", enroll.SpecFile, fi.Mode().Type())
	}
	b, err := io.ReadAll(io.LimitReader(f, enrolledSpecLimit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > enrolledSpecLimit {
		return nil, fmt.Errorf("state/%s is over %d bytes", enroll.SpecFile, enrolledSpecLimit)
	}
	return b, nil
}

// resolveTmpfsBudget is the tmpfs budget the daemon would run with: the
// enrolled spec (state/spec.json) with the config laid over it, as
// daemon.BaseSpec merges them (an omitted key inherits, an explicit 0
// replaces), and whether gate_sandbox is offered (capacity > 0) there.
// Without an enrolled spec it is the config's own value, or "unset" when
// the config omits it. An enrolled spec that cannot be read or merged
// (the daemon would not start on it) is err, with the config's own values.
func resolveTmpfsBudget(cfg *daemon.Config, stateDir string) (mb int64, source string, gateOffered bool, err error) {
	enrolled, err := readEnrolledSpec(stateDir)
	if err == nil && enrolled != nil {
		base, berr := daemon.BaseSpec(enrolled, cfg)
		if berr == nil {
			source = "enrolled"
			if cfg.TmpfsBudgetMB != nil {
				source = "config"
			}
			gate, _ := base.CapacitiesTotal.Get("gate_sandbox")
			return base.TmpfsBudgetMB, source, gate > 0, nil
		}
		err = fmt.Errorf("state/%s: %v", enroll.SpecFile, berr)
	}
	for _, kv := range cfg.Capacities {
		if kv.K == "gate_sandbox" && kv.V > 0 {
			gateOffered = true
		}
	}
	if cfg.TmpfsBudgetMB == nil {
		return 0, "unset", gateOffered, err
	}
	return *cfg.TmpfsBudgetMB, "config", gateOffered, err
}

// tmpfsBudgetIssue checks the effective tmpfs_budget_mb as daemon.Run
// does at every start, whatever the node offers ("" when in range or
// unset). Without a config it is the enrolled spec's, as the daemon runs
// it with an empty configuration. An enrolled spec the daemon could not
// read or merge is an issue too.
func tmpfsBudgetIssue(cfg *daemon.Config, stateDir string) string {
	noConfig := cfg == nil
	if noConfig {
		cfg = &daemon.Config{}
	}
	mb, source, gateOffered, err := resolveTmpfsBudget(cfg, stateDir)
	switch {
	case err != nil:
		return fmt.Sprintf("the enrolled spec cannot be read or merged (%v): the daemon will not start", err)
	case source == "unset":
		return ""
	case daemon.CheckTmpfsBudget(mb) != nil:
		return fmt.Sprintf("tmpfs_budget_mb=%d (from %s) is out of range (0 to %d): the daemon will not start", mb, source, int64(proto.MaxTmpfsBudgetMB))
	case noConfig && mb == 0 && gateOffered:
		// The gate readiness check reports this with --config (the
		// enrolled gate puts the gate in scope); without one, here.
		return fmt.Sprintf("tmpfs_budget_mb=0 (from %s) disables tmpfs reservations while gate_sandbox is offered: no gate can run", source)
	}
	return ""
}

// doctorScopes is which readiness doctor evaluates: the agent side when
// the config names agents, the gate side when it does not or when the
// gate is offered, by the config or by the enrolled spec the daemon
// merges it with (capacities_total omitted inherits gate_sandbox).
func doctorScopes(cfg *daemon.Config, stateDir string) (hasGate, hasAgent bool) {
	hasAgent = configHasAgent(cfg)
	_, _, enrolledGate, _ := resolveTmpfsBudget(cfg, stateDir) // an unreadable spec: tmpfsBudgetIssue
	return !hasAgent || configHasGate(cfg) || enrolledGate, hasAgent
}

func configHasAgent(cfg *daemon.Config) bool {
	if cfg == nil {
		return false
	}
	if len(cfg.AgentEngines) > 0 || cfg.HerdrSocket != "" || len(cfg.KeepRoutes) > 0 {
		return true
	}
	for _, kv := range cfg.Capacities {
		if kv.K == "agent_session" || strings.HasPrefix(kv.K, "agent_") {
			return true
		}
	}
	return false
}

func configHasGate(cfg *daemon.Config) bool {
	if cfg == nil {
		return false
	}
	if cfg.GatePGBin != "" || cfg.GateToolchain != nil {
		return true
	}
	for _, kv := range cfg.Capacities {
		if kv.K == "gate_sandbox" && kv.V > 0 {
			return true
		}
	}
	return false
}

func evaluateAgentReadiness(ctx context.Context, cfg *daemon.Config) *agentReadinessReport {
	herdr := probeHerdr(ctx, cfg.HerdrSocket)
	rep := &agentReadinessReport{
		Herdr:   herdr,
		Engines: make(map[string]agentexec.EngineProbeResult),
	}
	if !herdr.OK {
		errMsg := herdr.Error
		if errMsg == "" {
			errMsg = "unavailable"
		}
		rep.Issues = append(rep.Issues, "spawn-hc unavailable: "+errMsg)
	}

	engineSet := configuredLiveProbeEngines(cfg)

	engineNames := make([]string, 0, len(engineSet))
	for eng := range engineSet {
		engineNames = append(engineNames, eng)
	}
	sort.Strings(engineNames)

	for _, eng := range engineNames {
		ep := probeEngine(ctx, eng, engineSet[eng])
		rep.Engines[eng] = ep
		if ep.OK {
			rep.ReadyEngines = append(rep.ReadyEngines, eng)
		} else {
			rep.DegradedEngines = append(rep.DegradedEngines, eng)
			errMsg := ep.Error
			if errMsg == "" {
				errMsg = "unavailable"
			}
			rep.Issues = append(rep.Issues, fmt.Sprintf("engine %s unavailable: %s", eng, errMsg))
		}
	}

	sort.Strings(rep.Issues)
	rep.Ready = herdr.OK && len(rep.DegradedEngines) == 0 && (len(engineNames) == 0 || len(rep.ReadyEngines) > 0)
	return rep
}

func plainRegularNonEmpty(path string) bool {
	fi, err := os.Lstat(path)
	return err == nil && fi.Mode()&os.ModeSymlink == 0 && fi.Mode().IsRegular() && fi.Size() > 0
}

func isExecutableFile(path string) bool {
	fi, err := os.Stat(path)
	return err == nil && fi.Mode().IsRegular() && fi.Mode()&0o111 != 0
}

func lookPathInList(name, pathList string) (string, bool) {
	if strings.Contains(name, "/") {
		if isExecutableFile(name) {
			return name, true
		}
		return "", false
	}
	for _, dir := range filepath.SplitList(pathList) {
		if dir == "" {
			continue
		}
		cand := filepath.Join(dir, name)
		if isExecutableFile(cand) {
			return cand, true
		}
	}
	return "", false
}

func writeDiagnosticText(w io.Writer, rep diagnosticReport) {
	sha := rep.Build.BuildSHA
	if sha == "" {
		sha = "unstamped"
	}
	fmt.Fprintf(w, "mode: %s\n", rep.Mode)
	fmt.Fprintf(w, "healthy: %t\n", rep.Healthy)
	if rep.TmpfsBudgetIssue != "" {
		fmt.Fprintf(w, "tmpfs_budget: %s\n", rep.TmpfsBudgetIssue)
	}
	fmt.Fprintf(w, "root: %s (state_dir_exists=%t)\n", rep.Root, rep.StateDirExists)
	if rep.ZeroDBEnv.OK {
		fmt.Fprintln(w, "zero_db_env: ok=true")
	} else {
		fmt.Fprintf(w, "zero_db_env: ok=false forbidden_vars=%s\n", strings.Join(rep.ZeroDBEnv.ForbiddenVars, ","))
	}
	fmt.Fprintf(w, "build: version=%s sha=%s go=%s os=%s/%s\n",
		rep.Build.Version, sha, rep.Build.GoVersion, rep.Build.GOOS, rep.Build.GOARCH)
	fmt.Fprintf(w, "sandbox: namespace_supported=%t bwrap_found=%t",
		rep.Sandbox.NamespaceSupported, rep.Sandbox.Bwrap.Found)
	if rep.Sandbox.Bwrap.Found {
		fmt.Fprintf(w, " bwrap_path=%s", rep.Sandbox.Bwrap.Path)
		if rep.Sandbox.Bwrap.Version != "" {
			fmt.Fprintf(w, " bwrap_version=%q", rep.Sandbox.Bwrap.Version)
		}
		if rep.Sandbox.Bwrap.Probed {
			fmt.Fprintf(w, " bwrap_runnable=%t", rep.Sandbox.Bwrap.Runnable)
		}
	}
	if rep.Sandbox.Bwrap.Error != "" {
		fmt.Fprintf(w, " bwrap_error=%q", rep.Sandbox.Bwrap.Error)
	}
	fmt.Fprintln(w)
	fmt.Fprintf(w, "cas: path=%s exists=%t initialized=%t marker_valid=%t healthy=%t objects=%d chunk_indexes=%d pins=%d tmp=%d\n",
		rep.CAS.Path, rep.CAS.Exists, rep.CAS.Initialized, rep.CAS.MarkerValid, rep.CAS.Healthy,
		rep.CAS.ObjectCount, rep.CAS.ChunkIndexCount, rep.CAS.PinCount, rep.CAS.TmpCount)
	if len(rep.CAS.Issues) > 0 {
		fmt.Fprintf(w, "cas_issues: %s\n", strings.Join(rep.CAS.Issues, "; "))
	}
	if rep.Storage != nil {
		writeStorageText(w, rep.Storage)
	}
	if rep.Telemetry != nil {
		t := rep.Telemetry
		fmt.Fprintf(w, "telemetry: jobs=%d wall_ms=%d cas_hits=%d cas_misses=%d bytes_fetched=%d bytes_deduped=%d transient_5xx=%d(502=%d,503=%d) transport_errs=%d unsigned=%d backoffs=%d backoff_ms=%d consecutive_502_503=%d\n",
			t.JobsCompleted, t.TotalWallMs, t.CASHits, t.CASMisses, t.BytesFetched, t.BytesDeduped,
			t.TransientRefusals, t.Gateway502, t.Gateway503, t.TransportErrors, t.UnsignedAnswers,
			t.BackoffEvents, t.TotalBackoffMs, t.Consecutive502503)
		if len(t.AgentFaults) > 0 {
			fmt.Fprintf(w, "agent_faults: %s\n", strings.Join(t.AgentFaults, "; "))
		}
	}
	if v := rep.OomProtection; v != nil {
		fmt.Fprintf(w, "oom_protection: %s", v.Status)
		if v.DaemonScore != nil {
			fmt.Fprintf(w, " daemon_score=%d", *v.DaemonScore)
		}
		if v.HCScore != nil {
			fmt.Fprintf(w, " hc_score=%d", *v.HCScore)
		}
		if v.ChildFloorScore != nil {
			fmt.Fprintf(w, " child_floor_score=%d", *v.ChildFloorScore)
		}
		if v.Reason != "" {
			fmt.Fprintf(w, " reason=%q", v.Reason)
		}
		fmt.Fprintln(w)
	}
	if rep.GateReadiness != nil {
		gr := rep.GateReadiness
		fmt.Fprintf(w, "gate_readiness: ready=%t sandbox=%s work_root_ok=%t gate_pg_ok=%t forbid_readable_ok=%t(%d) f4_budget_ok=%t\n",
			gr.Ready, gr.SandboxMode, gr.WorkRootOK, gr.GatePGOK, gr.ForbidReadableOK, gr.ForbidReadableCount, gr.F4BudgetOK)
		if gr.Toolchain != nil {
			fmt.Fprintf(w, "gate_toolchain: version=%s ready=%t verified=%t dir=%s\n",
				gr.Toolchain.Version, gr.Toolchain.Ready, gr.Toolchain.Verified, gr.Toolchain.Dir)
		}
		if len(gr.Issues) > 0 {
			fmt.Fprintf(w, "gate_issues: %s\n", strings.Join(gr.Issues, "; "))
		}
	}
	if rep.AgentReadiness != nil {
		ar := rep.AgentReadiness
		fmt.Fprintf(w, "agent_readiness: ready=%t herdr_ok=%t herdr_gen=%d ready_engines=%s degraded_engines=%s\n",
			ar.Ready, ar.Herdr.OK, ar.Herdr.Generation,
			strings.Join(ar.ReadyEngines, ","), strings.Join(ar.DegradedEngines, ","))
		if len(ar.Issues) > 0 {
			fmt.Fprintf(w, "agent_issues: %s\n", strings.Join(ar.Issues, "; "))
		}
	}
	if ka := rep.KeepAgent; ka != nil {
		fmt.Fprintf(w, "keep_agent: state=%s socket=%s", ka.State, ka.Socket)
		if ka.Epoch > 0 {
			fmt.Fprintf(w, " epoch=%d", ka.Epoch)
		}
		if ka.Error != "" {
			fmt.Fprintf(w, " error=%q", ka.Error)
		}
		fmt.Fprintln(w)
	}
	if gp := rep.GuardianPool; gp != nil {
		fmt.Fprintf(w, "guardian_pool: enabled=%v mode=%s zero_keep=%v primary=%s candidates=%d filtered_banned=%d\n",
			gp.Enabled, gp.Mode, gp.ZeroKeep, gp.Primary, len(gp.Candidates), len(gp.FilteredBanned))
	}
	writeLiveProbeText(w, rep.LiveProbe)
}

func defaultProbeKeepAgent(ctx context.Context, sock string) *keepAgentReport {
	pCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	st, err := agentexec.NewKeepClient(sock).Status(pCtx)
	if err != nil {
		return &keepAgentReport{Socket: sock, State: "down", Error: firstLineLimited(err.Error(), 160)}
	}
	return &keepAgentReport{
		Socket: sock,
		State:  st.CanonicalState(),
		Epoch:  st.Epoch,
	}
}

func defaultProbeBwrap(ctx context.Context, runExecProbe bool) bwrapReport {
	return probeBwrapInPath(ctx, runExecProbe, "")
}

func probeBwrapInPath(ctx context.Context, runExecProbe bool, searchPath string) bwrapReport {
	var path string
	if searchPath == "" {
		var err error
		path, err = exec.LookPath("bwrap")
		if err != nil {
			return bwrapReport{Found: false, Error: "bwrap not found in PATH"}
		}
	} else {
		var ok bool
		path, ok = lookPathInList("bwrap", searchPath)
		if !ok {
			return bwrapReport{Found: false, Error: "bwrap not found in gate_path"}
		}
	}
	rep := bwrapReport{
		Found: true,
		Path:  path,
	}

	vCtx, vCancel := context.WithTimeout(ctx, 3*time.Second)
	defer vCancel()
	vCmd := exec.CommandContext(vCtx, path, "--version")
	vCmd.Env = []string{"LC_ALL=C"}
	var vOut bytes.Buffer
	vCmd.Stdout = &vOut
	vCmd.Stderr = &vOut
	if err := vCmd.Run(); err != nil {
		rep.Error = fmt.Sprintf("bwrap --version: %v", err)
		return rep
	}
	rep.Version = firstLineLimited(vOut.String(), 128)

	if !runExecProbe {
		return rep
	}
	trueBin, err := exec.LookPath("true")
	if err != nil {
		for _, fallback := range []string{"/usr/bin/true", "/bin/true"} {
			if st, serr := os.Stat(fallback); serr == nil && !st.IsDir() {
				trueBin = fallback
				err = nil
				break
			}
		}
	}
	if err != nil {
		rep.Probed = true
		rep.Error = "true binary not found for bwrap probe"
		return rep
	}

	pCtx, pCancel := context.WithTimeout(ctx, 3*time.Second)
	defer pCancel()
	pCmd := exec.CommandContext(pCtx, path, "--ro-bind", "/", "/", "--unshare-user", "--proc", "/proc", "--", trueBin)
	pCmd.Env = []string{"PATH=/usr/bin:/bin", "LC_ALL=C"}
	var pOut bytes.Buffer
	pCmd.Stdout = &pOut
	pCmd.Stderr = &pOut
	rep.Probed = true
	if err := pCmd.Run(); err != nil {
		msg := firstLineLimited(pOut.String(), 200)
		if msg != "" {
			rep.Error = fmt.Sprintf("%v: %s", err, msg)
		} else {
			rep.Error = err.Error()
		}
		return rep
	}
	rep.Runnable = true
	return rep
}

func firstLineLimited(s string, max int) string {
	s = strings.TrimSpace(s)
	if idx := strings.IndexByte(s, '\n'); idx >= 0 {
		s = strings.TrimSpace(s[:idx])
	}
	if len(s) > max {
		return s[:max]
	}
	return s
}

// probeLiveProbe is the deterministic seam overridden by doctor tests; only
// the opt-in --live-probe branch calls it (never run/heartbeat/dispatch).
var probeLiveProbe = agentexec.RunLiveProbe

// configuredLiveProbeEngines mirrors agent scope from agent_engines plus
// positive agent_* capacities used by evaluateAgentReadiness.
func configuredLiveProbeEngines(cfg *daemon.Config) map[string]string {
	engines := map[string]string{}
	if cfg == nil {
		return engines
	}
	for engine, bin := range cfg.AgentEngines {
		engines[engine] = bin
	}
	for _, kv := range cfg.Capacities {
		if kv.V <= 0 {
			continue
		}
		if engine, ok := strings.CutPrefix(kv.K, "agent_"); ok && engine != "session" {
			if _, exists := engines[engine]; !exists {
				engines[engine] = ""
			}
		}
	}
	return engines
}

// runDoctorLiveProbe uses its own bounded context; it never opens the herdr UDS.
func runDoctorLiveProbe(cfg *daemon.Config) *agentexec.LiveProbeResult {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	return probeLiveProbe(ctx, configuredLiveProbeEngines(cfg))
}

func writeLiveProbeText(w io.Writer, r *agentexec.LiveProbeResult) {
	if r == nil {
		return
	}
	fmt.Fprintf(w, "live_probe: status=%s engines=%d hosts=%d findings=%d temp_files=%d duration_ms=%d\n",
		r.Status, len(r.Engines), len(r.Hosts), len(r.Findings), len(r.TempFiles), r.DurationMS)
	if r.Reason != "" {
		fmt.Fprintf(w, "live_probe_reason: %s\n", r.Reason)
	}
	for _, e := range r.Engines {
		fmt.Fprintf(w, "  engine %s: %s binary=%q tools=%d schema_ok=%t hosts=%d version=%q error=%q\n",
			e.Engine, e.Status, e.Binary, e.Tools, e.SchemaOK, len(e.Hosts), e.Version, e.Error)
	}
	for _, f := range r.Findings {
		fmt.Fprintf(w, "  finding: %s %s\n", f.Kind, f.Detail)
	}
	for _, h := range r.Hosts {
		fmt.Fprintf(w, "  host: %s%s requests=%d\n", h.Host, h.Path, h.Requests)
	}
}

func certifiedBackendDescriptors() []agentbackend.Descriptor {
	descs := builtins.Descriptors()
	sort.Slice(descs, func(i, j int) bool { return descs[i].ID < descs[j].ID })
	return descs
}
