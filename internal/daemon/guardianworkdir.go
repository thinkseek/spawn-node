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

// gcKeep is every directory a GC sweep must never touch: the node's own
// boot directories, every Guardian workdir seen since boot (active or
// retired across reloads), every engine home seen (configured and resolved,
// active or retired), and the active/reloaded homes and Guardian workdir now
// in force, instead of a boot-time snapshot.
func (n *Node) gcKeep() []string {
	seen := map[string]bool{}
	var out []string
	add := func(p string) {
		p = strings.TrimSpace(p)
		if p == "" {
			return
		}
		p = filepath.Clean(p)
		if seen[p] {
			return
		}
		seen[p] = true
		out = append(out, p)
	}
	n.reloadMu.Lock()
	cfg := n.cfg
	canon := maps.Clone(n.canonHomes)
	n.reloadMu.Unlock()
	for _, p := range n.keep {
		add(p)
	}
	for _, p := range n.guardianWorkdirsSeen() {
		add(p)
	}
	for _, p := range n.engineHomesSeen() {
		add(p)
	}
	for _, p := range canon {
		add(p)
	}
	if cfg != nil {
		for _, p := range cfg.AgentEngineHomes {
			add(p)
		}
		if cfg.Guardian != nil {
			add(cfg.Guardian.Workdir)
		}
	}
	return out
}

func mergeEngineMaps(configured, resolved map[string]string) map[string]string {
	out := make(map[string]string, len(configured)+len(resolved))
	maps.Copy(out, configured)
	for k, v := range resolved {
		if v != "" {
			out[k] = v
		}
	}
	return out
}
