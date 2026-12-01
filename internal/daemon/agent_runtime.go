package daemon

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"

	"github.com/thinkseek/spawn-node/agentexec"
	"github.com/thinkseek/spawn-node/identity"
	"github.com/thinkseek/spawn-node/internal/hostdisk"
	"github.com/thinkseek/spawn-node/sandbox"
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
	version, err := probe(ctx, agentexec.JailProbe{Bwrap: bwrap, Empty: empty, NodeKey: filepath.Join(stateDir, identity.KeyFile), Scratch: scratch})
	if err != nil {
		logf("agent jail: %v: unattended agents are not offered", err)
		return nil, ""
	}
	logf("agent jail: %s, %s", bwrap, version)
	return &agentexec.Jail{Bwrap: bwrap, Empty: empty, Masks: masks.Masks(), Logf: logf}, version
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
