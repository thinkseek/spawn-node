package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/thinkseek/spawn-node/internal/daemon"
	"github.com/thinkseek/spawn-node/internal/gatetoolchain"
)

var (
	ensureGateToolchain = gatetoolchain.Ensure
	probeGateToolchain  = gatetoolchain.Probe
)

type toolchainDoctorReport struct {
	Ready       bool                         `json:"ready"`
	Version     string                       `json:"version"`
	Dir         string                       `json:"dir"`
	ActiveDir   string                       `json:"active_dir"`
	Verified    bool                         `json:"verified"`
	ProbeSHA256 string                       `json:"probe_sha256,omitempty"`
	Output      []string                     `json:"output,omitempty"`
	Inspect     *gatetoolchain.InspectReport `json:"inspect,omitempty"`
	Issues      []string                     `json:"issues,omitempty"`
}

func cmdToolchain(args []string, _ io.Reader, stdout, stderr io.Writer) int {
	if len(args) == 0 || (args[0] != "sync" && args[0] != "doctor") {
		fmt.Fprintln(stderr, "usage: spawn-node toolchain <sync|doctor> --config <file> [--root <dir>] [--json]")
		return exitUsage
	}
	sub := args[0]
	fs := flag.NewFlagSet("toolchain "+sub, flag.ContinueOnError)
	fs.SetOutput(stderr)
	cfgPath := fs.String("config", "", "node config JSON containing gate_toolchain")
	root := fs.String("root", "", "state root (default $HOME/.spawn-node)")
	asJSON := fs.Bool("json", false, "emit JSON output")
	if err := fs.Parse(args[1:]); err != nil || *cfgPath == "" || fs.NArg() != 0 {
		fmt.Fprintf(stderr, "spawn-node toolchain %s: --config is required\n", sub)
		return exitUsage
	}
	dir, err := rootDir(*root)
	if err != nil {
		fmt.Fprintf(stderr, "spawn-node toolchain %s: %v\n", sub, err)
		return exitFailure
	}
	cfg, err := daemon.LoadConfig(*cfgPath)
	if err != nil || cfg.GateToolchain == nil {
		if err == nil {
			err = fmt.Errorf("config has no gate_toolchain section")
		}
		fmt.Fprintf(stderr, "spawn-node toolchain %s: %v\n", sub, err)
		return exitFailure
	}
	spec := *cfg.GateToolchainSpec()
	emitJSON := func(v any) int {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(v); err != nil {
			fmt.Fprintf(stderr, "spawn-node toolchain %s: %v\n", sub, err)
			return exitFailure
		}
		return exitOK
	}
	if sub == "sync" {
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		st, err := ensureGateToolchain(ctx, spec, gatetoolchain.Options{
			Root: dir, Logf: func(f string, a ...any) { fmt.Fprintf(stderr, f+"\n", a...) },
		})
		if err != nil {
			fmt.Fprintf(stderr, "spawn-node toolchain sync: %v\n", err)
			return exitFailure
		}
		if *asJSON {
			return emitJSON(st)
		}
		fmt.Fprintf(stdout, "toolchain sync: ready version=%s dir=%s downloaded=%t adopted=%t probe_sha256=%s\n",
			st.Version, st.Dir, st.Downloaded, st.Adopted, st.ProbeSHA256)
		return exitOK
	}
	insp := gatetoolchain.QuickInspectActive(spec, dir)
	rep := toolchainDoctorReport{
		Version: insp.Version, Dir: insp.Dir, ActiveDir: insp.ActiveDir, Verified: insp.Verified, Inspect: insp,
	}
	for _, iss := range insp.Issues {
		if !strings.Contains(iss, "missing verified marker") {
			rep.Issues = append(rep.Issues, iss)
		}
	}
	probeDir := insp.ActiveDir
	if _, err := os.Stat(probeDir); err != nil {
		probeDir = filepath.Join(insp.Dir, "releases", spec.Version)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	if pr, err := probeGateToolchain(ctx, probeDir); err != nil {
		rep.Issues = append(rep.Issues, err.Error())
	} else {
		rep.ProbeSHA256, rep.Output = pr.ProbeSHA256, pr.Output
	}
	rep.Ready = len(rep.Issues) == 0
	if *asJSON {
		if rc := emitJSON(rep); rc != exitOK {
			return rc
		}
	} else {
		fmt.Fprintf(stdout, "toolchain doctor: ready=%t version=%s dir=%s verified=%t probe_sha256=%s\n",
			rep.Ready, rep.Version, rep.Dir, rep.Verified, rep.ProbeSHA256)
		if len(rep.Issues) > 0 {
			fmt.Fprintf(stdout, "issues: %s\n", strings.Join(rep.Issues, "; "))
		}
	}
	if !rep.Ready {
		return exitFailure
	}
	return exitOK
}
