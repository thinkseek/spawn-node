package daemon

import (
	"maps"
	"path/filepath"
	"slices"
	"strings"
)

func guardianWorkdirOf(c *Config) string {
	if c == nil || c.Guardian == nil {
		return ""
	}
	w := strings.TrimSpace(c.Guardian.Workdir)
	if w == "" || !filepath.IsAbs(w) || filepath.Clean(w) == "/" {
		return ""
	}
	return filepath.Clean(w)
}

// noteGuardianWorkdir records c's explicit Guardian workdir as seen since
// boot; every seen workdir (active or retired) stays masked.
func (n *Node) noteGuardianWorkdir(c *Config) {
	if n == nil {
		return
	}
	w := guardianWorkdirOf(c)
	if w == "" {
		return
	}
	n.guardianMu.Lock()
	if n.guardianWorkdirs == nil {
		n.guardianWorkdirs = map[string]bool{}
	}
	n.guardianWorkdirs[w] = true
	n.guardianMu.Unlock()
}

// guardianWorkdirsSeen is every explicit Guardian workdir seen since boot
// (active and retired), sorted.
func (n *Node) guardianWorkdirsSeen() []string {
	if n == nil {
		return nil
	}
	n.guardianMu.Lock()
	defer n.guardianMu.Unlock()
	return slices.Sorted(maps.Keys(n.guardianWorkdirs))
}

// agentKeepProtected is the KeepProtected hook of the agent executor: every
// engine home and Guardian workdir seen since boot, and the gate slots.
func (n *Node) agentKeepProtected(workRoot string) func() []string {
	return func() []string {
		out := append([]string(nil), n.engineHomesSeen()...)
		out = append(out, n.guardianWorkdirsSeen()...)
		if workRoot != "" {
			out = append(out, filepath.Join(workRoot, "w"))
		}
		return out
	}
}
