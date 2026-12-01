package daemon

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"sort"
	"strings"

	"github.com/thinkseek/spawn-node/agentexec"
	"github.com/thinkseek/spawn-node/heartbeat"
	"github.com/thinkseek/spawn-node/identity"
	"github.com/thinkseek/spawn-node/internal/hostdisk"
	"github.com/thinkseek/spawn-node/sandbox"
	"github.com/thinkseek/spawn-node/spec"
)

// ExitRootWrite is the status of a node that would write "/" (§1.5): a
// node offering unattended capacity keeps every path it writes off the
// root device. Like 401 revoked, it must not restart-loop.
const ExitRootWrite = 78

// RootWrites lists, sorted, the paths among paths on the same device as
// "/" (st_dev(path) == st_dev("/")), the nearest existing ancestor
// standing for a path not made yet.
func RootWrites(disks hostdisk.Host, paths []string) ([]string, error) {
	root, err := disks.Dev("/")
	if err != nil {
		return nil, err
	}
	var out []string
	seen := map[string]bool{}
	for _, p := range paths {
		if p == "" || seen[p] {
			continue
		}
		seen[p] = true
		d, err := disks.Dev(p)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", p, err)
		}
		if d == root {
			out = append(out, p)
		}
	}
	sort.Strings(out)
	return out, nil
}

// unattendedOffered: the node would offer unattended capacity, gates in
// the namespace sandbox or agents in the jail (the spec before the probes:
// a probe only takes capacity away).
func unattendedOffered(base *spec.Spec, c *Config, nsSupported, defaultLauncher bool) bool {
	if runtime.GOOS != "linux" || !nsSupported || !defaultLauncher || c.Sandbox == "direct-unsafe" {
		return false
	}
	gates, _ := base.CapacitiesTotal.Get("gate_sandbox")
	return gates > 0 || len(c.AgentEngineHomes) > 0
}

// rootWritePaths is every place the node writes: state, the work roots,
// the store, results, the L1 roots and the engine homes.
func rootWritePaths(stateDir, root string, c *Config) []string {
	workRoot, agentWorkRoot := c.WorkRoots(root)
	paths := []string{stateDir, workRoot, agentWorkRoot, filepath.Join(root, "cas"), filepath.Join(root, "results")}
	paths = append(paths, c.L1Roots...)
	for _, h := range c.AgentEngineHomes {
		paths = append(paths, h)
	}
	return paths
}

// RootWritesErr is nil when none of paths lies on the root device.
func RootWritesErr(disks hostdisk.Host, paths []string) error {
	onRoot, err := RootWrites(disks, paths)
	if err == nil && len(onRoot) > 0 {
		err = fmt.Errorf("on the root device: %s", strings.Join(onRoot, ", "))
	}
	return err
}

// checkRootWrites is exit 78 when any of paths lies on the root device.
func checkRootWrites(disks hostdisk.Host, paths []string) error {
	onRoot, err := RootWrites(disks, paths)
	if err != nil {
		return &heartbeat.ExitError{Code: ExitRootWrite, Reason: "root-write check: " + err.Error()}
	}
	if len(onRoot) > 0 {
		return &heartbeat.ExitError{Code: ExitRootWrite, Reason: fmt.Sprintf("node data on the root device (%s): move it to a data mount", strings.Join(onRoot, ", "))}
	}
	return nil
}

// JailEmptyFile is the jail's private empty 0444 file in the state dir.
const JailEmptyFile = "jail-empty"

// jailSetup probes the agent jail on a Linux node that runs runtime-2
// agents (agent_engine_homes set) with the namespace sandbox: bwrap with
// --size and a smoke jail. It returns the jail (nil: none) and
// versions["agent-jail"] ("" off Linux, always).
func jailSetup(ctx context.Context, c *Config, nsSupported, defaultLauncher bool, stateDir, scratch string, masks agentexec.MaskSet,
	probe func(context.Context, agentexec.JailProbe) (string, error), logf func(string, ...any)) (*agentexec.Jail, string) {
	if runtime.GOOS != "linux" || !nsSupported || !defaultLauncher || c.Sandbox == "direct-unsafe" || len(c.AgentEngineHomes) == 0 {
		return nil, ""
	}
	path := c.GatePath
	if path == "" {
		path = os.Getenv("PATH")
	}
	bwrap, err := sandbox.LookPath("bwrap", []string{"PATH=" + path})
	if err != nil {
		logf("agent jail: bwrap not found: unattended agents are not offered")
		return nil, ""
	}
	if abs, err := filepath.Abs(bwrap); err == nil {
		bwrap = abs
	}
	empty := filepath.Join(stateDir, JailEmptyFile)
	if err := agentexec.EnsureEmptyFile(empty); err != nil {
		logf("agent jail: %v: unattended agents are not offered", err)
		return nil, ""
	}
	if probe == nil {
		probe = func(ctx context.Context, p agentexec.JailProbe) (string, error) { return p.Run(ctx) }
	}
	ms := masks.Masks()
	version, err := probe(ctx, agentexec.JailProbe{Bwrap: bwrap, Empty: empty, Masks: ms, NodeKey: filepath.Join(stateDir, identity.KeyFile),
		Unreachable: herdrSockets(c.HerdrSocket, masks.Environ), Scratch: scratch})
	if err != nil {
		logf("agent jail: %v: unattended agents are not offered", err)
		return nil, ""
	}
	logf("agent jail: %s, %s", bwrap, version)
	return &agentexec.Jail{Bwrap: bwrap, Empty: empty, Masks: ms, Logf: logf}, version
}

// herdrSockets are the spawn-hc endpoints the probe proves unreachable
// from inside the jail: the configured one and every one discovered.
func herdrSockets(configured string, environ []string) []string {
	var out []string
	if configured != "" {
		out = append(out, configured)
	}
	for _, s := range agentexec.DiscoverHerdrSockets(environ) {
		if !slices.Contains(out, s) {
			out = append(out, s)
		}
	}
	return out
}

var jobDirRE = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{7,63}\.[0-9]{1,20}$`)

// SweepJobDirs removes every <root>/spawn-node/{gate,agent}/<job>.<epoch>
// whose lease the node no longer holds (startup, §1.5: GC hooks). It
// returns what it removed.
func SweepJobDirs(roots []string, held map[string]bool) []string {
	var removed []string
	for _, r := range roots {
		for _, kind := range []string{"gate", "agent"} {
			dir := filepath.Join(r, "spawn-node", kind)
			ents, err := os.ReadDir(dir)
			if err != nil {
				continue
			}
			for _, e := range ents {
				if !e.IsDir() || !jobDirRE.MatchString(e.Name()) || held[e.Name()] {
					continue
				}
				p := filepath.Join(dir, e.Name())
				if os.RemoveAll(p) == nil {
					removed = append(removed, p)
				}
			}
		}
	}
	return removed
}
