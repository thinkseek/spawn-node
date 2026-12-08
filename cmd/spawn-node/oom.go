package main

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/thinkseek/spawn-node/sandbox"
)

func init() {
	commands["protect"] = cmdProtect
	extraUsage = append(extraUsage, `
  spawn-node protect [--dry-run] [--undo] [--yes] [--unit-dir <dir>]
      Write (or, with --undo, remove) a systemd --user drop-in pinning
      OOMScoreAdjust=`+strconv.Itoa(daemonOOMScoreAdj)+` on spawn-node.service and spawn-hc.service. Shows the
      change and asks first unless --yes; --dry-run never touches disk.
      Restarting the units is left to the operator.
`)
}

// OomProtectionStatus is the closed doctor verdict on the OOM order.
type OomProtectionStatus string

const (
	OomProtected           OomProtectionStatus = "protected"
	OomExposed             OomProtectionStatus = "exposed"
	OomUnsupportedPlatform OomProtectionStatus = "unsupported_platform"
)

// OomProtectionVerdict: protected when every running daemon unit's
// effective oom_score_adj is below the gate floor (the kernel then kills
// a gate first).
type OomProtectionVerdict struct {
	Status          OomProtectionStatus `json:"status"`
	DaemonScore     *int                `json:"daemon_score,omitempty"`
	HCScore         *int                `json:"hc_score,omitempty"`
	ChildFloorScore *int                `json:"child_floor_score,omitempty"`
	Reason          string              `json:"reason,omitempty"`
	SuggestedDropIn string              `json:"suggested_drop_in,omitempty"`
}

const (
	daemonOOMScoreAdj = -500
	oomDropInName     = "50-spawn-oom.conf"
	oomDropInMarker   = "# Written by `spawn-node protect`; `spawn-node protect --undo` removes it."
	nodeUnit          = "spawn-node.service"
	hcUnit            = "spawn-hc.service"
)

var protectedUnits = []string{nodeUnit, hcUnit}

func oomDropIn() string {
	return oomDropInMarker + "\n[Service]\nOOMScoreAdjust=" + strconv.Itoa(daemonOOMScoreAdj) + "\n"
}

// unitScore is what systemd and the kernel say about one unit.
type unitScore struct {
	Running   bool
	Effective int // /proc/<MainPID>/oom_score_adj, when Running
	Asked     int // the unit's OOMScoreAdjust property
}

// Hooks overridden in unit tests.
var (
	oomGOOS        = runtime.GOOS
	probeUnitScore = defaultProbeUnitScore
)

// defaultProbeUnitScore asks systemd --user for the unit's MainPID and
// OOMScoreAdjust and reads the kernel's effective score of that PID.
func defaultProbeUnitScore(ctx context.Context, unit string) (unitScore, error) {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "systemctl", "--user", "show", "-p", "MainPID", "-p", "OOMScoreAdjust", unit).Output()
	if err != nil {
		return unitScore{}, fmt.Errorf("systemctl --user show %s: %v", unit, err)
	}
	var us unitScore
	var pid int
	for _, line := range strings.Split(string(out), "\n") {
		k, v, _ := strings.Cut(strings.TrimSpace(line), "=")
		switch k {
		case "MainPID":
			pid, _ = strconv.Atoi(v)
		case "OOMScoreAdjust":
			us.Asked, _ = strconv.Atoi(v)
		}
	}
	if pid <= 0 {
		return us, nil
	}
	b, err := os.ReadFile(filepath.Join("/proc", strconv.Itoa(pid), "oom_score_adj"))
	if err != nil {
		return us, nil // exited between the two reads
	}
	if us.Effective, err = strconv.Atoi(strings.TrimSpace(string(b))); err != nil {
		return us, fmt.Errorf("%s: oom_score_adj %q", unit, b)
	}
	us.Running = true
	return us, nil
}

// evaluateOomProtection is doctor's read-only OOM check.
func evaluateOomProtection(ctx context.Context) OomProtectionVerdict {
	if oomGOOS != "linux" {
		return OomProtectionVerdict{Status: OomUnsupportedPlatform, Reason: "OOM scores are Linux-only (" + oomGOOS + ")"}
	}
	node, err := probeUnitScore(ctx, nodeUnit)
	if err != nil {
		return OomProtectionVerdict{Status: OomExposed, Reason: err.Error(), SuggestedDropIn: oomDropIn()}
	}
	if !node.Running {
		return OomProtectionVerdict{Status: OomExposed, Reason: nodeUnit + " is not running", SuggestedDropIn: oomDropIn()}
	}
	v := OomProtectionVerdict{Status: OomProtected, DaemonScore: &node.Effective}
	floor := max(sandbox.GateOOMScoreAdj, node.Effective) // the helper only raises
	v.ChildFloorScore = &floor
	var reasons []string
	if node.Effective >= floor {
		reasons = append(reasons, fmt.Sprintf("%s oom_score_adj %d is not below the gate floor %d", nodeUnit, node.Effective, floor))
	}
	if node.Asked < node.Effective {
		reasons = append(reasons, fmt.Sprintf("%s asks OOMScoreAdjust=%d but runs at %d (the user manager cannot lower it)", nodeUnit, node.Asked, node.Effective))
	}
	// spawn-hc is optional: a node without agents has no such unit.
	if hc, err := probeUnitScore(ctx, hcUnit); err == nil && hc.Running {
		v.HCScore = &hc.Effective
		if hc.Effective >= floor {
			reasons = append(reasons, fmt.Sprintf("%s oom_score_adj %d is not below the gate floor %d", hcUnit, hc.Effective, floor))
		}
	}
	if node.Effective >= floor || (v.HCScore != nil && *v.HCScore >= floor) {
		v.Status = OomExposed
		v.SuggestedDropIn = oomDropIn()
	}
	v.Reason = strings.Join(reasons, "; ")
	return v
}

func cmdProtect(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("protect", flag.ContinueOnError)
	fs.SetOutput(stderr)
	dryRun := fs.Bool("dry-run", false, "show the change, write nothing")
	undo := fs.Bool("undo", false, "remove the drop-ins protect wrote")
	yes := fs.Bool("yes", false, "apply without asking")
	unitDir := fs.String("unit-dir", "", "systemd user unit directory (default $XDG_CONFIG_HOME/systemd/user)")
	if err := fs.Parse(args); err != nil {
		return exitUsage
	}
	if fs.NArg() != 0 {
		fmt.Fprintln(stderr, "spawn-node protect: unexpected positional arguments")
		return exitUsage
	}
	if oomGOOS != "linux" {
		fmt.Fprintf(stderr, "spawn-node protect: %s: systemd OOM drop-ins are Linux-only\n", OomUnsupportedPlatform)
		return exitFailure
	}
	dir := *unitDir
	if dir == "" {
		cfg, err := os.UserConfigDir()
		if err != nil {
			fmt.Fprintln(stderr, "spawn-node protect:", err)
			return exitFailure
		}
		dir = filepath.Join(cfg, "systemd", "user")
	}
	plan, err := planProtect(dir, *undo)
	if err != nil {
		fmt.Fprintln(stderr, "spawn-node protect:", err)
		return exitFailure
	}
	if len(plan) == 0 {
		fmt.Fprintln(stdout, "nothing to do")
		return exitOK
	}
	for _, c := range plan {
		if c.write {
			fmt.Fprintf(stdout, "write %s:\n%s", c.path, oomDropIn())
		} else {
			fmt.Fprintf(stdout, "remove %s\n", c.path)
		}
	}
	if *dryRun {
		fmt.Fprintln(stdout, "dry run: nothing written")
		return exitOK
	}
	if !*yes {
		fmt.Fprint(stdout, "apply? [y/N] ")
		line, _ := bufio.NewReader(stdin).ReadString('\n')
		if a := strings.ToLower(strings.TrimSpace(line)); a != "y" && a != "yes" {
			fmt.Fprintln(stdout, "aborted: nothing written")
			return exitFailure
		}
	}
	for _, c := range plan {
		if err := c.apply(); err != nil {
			fmt.Fprintln(stderr, "spawn-node protect:", err)
			return exitFailure
		}
	}
	fmt.Fprintln(stdout, "done; apply with: systemctl --user daemon-reload && systemctl --user restart "+strings.Join(protectedUnits, " "))
	return exitOK
}

type dropInChange struct {
	path  string
	write bool // false: remove
}

// planProtect is the changes that bring dir to the wanted state; it is
// empty when dir is there already (protect and undo are idempotent). A
// drop-in at our path that protect did not write is never touched.
func planProtect(dir string, undo bool) ([]dropInChange, error) {
	var plan []dropInChange
	for _, unit := range protectedUnits {
		p := filepath.Join(dir, unit+".d", oomDropInName)
		b, err := os.ReadFile(p)
		switch {
		case errors.Is(err, os.ErrNotExist):
			if !undo {
				plan = append(plan, dropInChange{path: p, write: true})
			}
		case err != nil:
			return nil, err
		case !bytes.HasPrefix(b, []byte(oomDropInMarker)):
			return nil, fmt.Errorf("%s was not written by spawn-node protect; leaving it alone", p)
		case undo:
			plan = append(plan, dropInChange{path: p})
		case string(b) != oomDropIn():
			plan = append(plan, dropInChange{path: p, write: true})
		}
	}
	return plan, nil
}

// apply writes atomically (temp file + rename) or removes the drop-in and
// then its directory if that left it empty.
func (c dropInChange) apply() error {
	d := filepath.Dir(c.path)
	if !c.write {
		if err := os.Remove(c.path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		_ = os.Remove(d) // fails, harmlessly, unless empty
		return nil
	}
	if err := os.MkdirAll(d, 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(d, "."+oomDropInName+".*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.WriteString(oomDropIn()); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Chmod(0o644); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), c.path)
}
