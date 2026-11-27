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
	"strings"
	"time"

	"github.com/thinkseek/spawn-node/internal/buildinfo"
	d6cas "github.com/thinkseek/spawn-node/internal/cas"
	"github.com/thinkseek/spawn-node/sandbox"
)

func init() {
	commands["doctor"] = cmdDoctor
	commands["status"] = cmdStatus
	extraUsage = append(extraUsage, `
  spawn-node status [--root <dir>] [--cas <dir>] [--json]
      Read-only summary of buildinfo, sandbox capabilities, and d6-cas-v1 store state.
  spawn-node doctor [--root <dir>] [--cas <dir>] [--json] [--strict]
      Read-only diagnostics including bwrap probe and CAS layout checks; exits 1
      under --strict when unhealthy.
`)
}

type buildReport struct {
	Version   string `json:"version"`
	BuildSHA  string `json:"build_sha"`
	GoVersion string `json:"go_version"`
	GOOS      string `json:"goos"`
	GOARCH    string `json:"goarch"`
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

type diagnosticReport struct {
	Mode           string              `json:"mode"`
	Root           string              `json:"root"`
	StateDirExists bool                `json:"state_dir_exists"`
	Build          buildReport         `json:"build"`
	Sandbox        sandboxReport       `json:"sandbox"`
	CAS            d6cas.InspectReport `json:"cas"`
	Healthy        bool                `json:"healthy"`
}

// probeBwrap is overridden in unit tests for deterministic bwrap scenarios.
var probeBwrap = defaultProbeBwrap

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
	asJSON := fs.Bool("json", false, "emit JSON report")
	var strict *bool
	if allowStrict {
		strict = fs.Bool("strict", false, "exit non-zero if unhealthy")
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
	casDir := *casRoot
	if casDir == "" {
		casDir = filepath.Join(dir, "cas")
	} else if abs, aerr := filepath.Abs(casDir); aerr == nil {
		casDir = abs
	}

	var stateExists bool
	if stFI, serr := os.Lstat(filepath.Join(dir, "state")); serr == nil && stFI.Mode()&os.ModeSymlink == 0 && stFI.IsDir() {
		stateExists = true
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	nsSupported := sandbox.Supported()
	bwrapRes := probeBwrap(ctx, mode == "doctor")
	casRes := d6cas.Inspect(casDir)

	rep := diagnosticReport{
		Mode:           mode,
		Root:           dir,
		StateDirExists: stateExists,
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
		CAS:     casRes,
		Healthy: casRes.Healthy && (nsSupported || bwrapRes.Runnable),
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

	if strict != nil && *strict && !rep.Healthy {
		return exitFailure
	}
	return exitOK
}

func writeDiagnosticText(w io.Writer, rep diagnosticReport) {
	sha := rep.Build.BuildSHA
	if sha == "" {
		sha = "unstamped"
	}
	fmt.Fprintf(w, "mode: %s\n", rep.Mode)
	fmt.Fprintf(w, "healthy: %t\n", rep.Healthy)
	fmt.Fprintf(w, "root: %s (state_dir_exists=%t)\n", rep.Root, rep.StateDirExists)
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
}

func defaultProbeBwrap(ctx context.Context, runExecProbe bool) bwrapReport {
	path, err := exec.LookPath("bwrap")
	if err != nil {
		return bwrapReport{Found: false, Error: "bwrap not found in PATH"}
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
