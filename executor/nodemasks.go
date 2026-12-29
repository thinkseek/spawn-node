package executor

import (
	"os"
	"path/filepath"
	"slices"
	"sort"

	"github.com/thinkseek/spawn-node/agentexec"
	"github.com/thinkseek/spawn-node/sandbox"
)

// nodeRootMaskSubdirs are the node root's private subtrees a gate must
// never read, derived from agentexec.NodeRootPrivateSubdirs (the shared
// SSOT). gate-toolchains and cargo-homes are read by gates (the toolchain
// and CARGO_HOME registry), so they are protected against engine homes but
// not masked wholesale here. repos is expanded around the gate's own
// mirror and target-cache around a bound target seed by expandRootMasks.
var nodeRootMaskSubdirs = func() []string {
	out := make([]string, 0, len(agentexec.NodeRootPrivateSubdirs))
	for _, sub := range agentexec.NodeRootPrivateSubdirs {
		if sub == "gate-toolchains" || sub == "cargo-homes" {
			continue
		}
		out = append(out, sub)
	}
	return out
}()

func nodeRootMaskPaths(root string) []string {
	if root == "" || !filepath.IsAbs(root) {
		return nil
	}
	out := make([]string, 0, len(nodeRootMaskSubdirs))
	for _, sub := range nodeRootMaskSubdirs {
		out = append(out, filepath.Join(filepath.Clean(root), sub))
	}
	return out
}

// expandRootMasks returns masks for root's sensitive subdirectories,
// expanding any one that holds a protected path (the job's own mirror in
// repos, a bound target seed in target-cache, the slot) into the siblings
// it must still mask, as prewarmMasks does: the protected path stays
// readable, nothing else there does.
func expandRootMasks(root string, protects []string) []string {
	cands := nodeRootMaskPaths(root)
	if len(cands) == 0 {
		return nil
	}
	ps := maskForms(protects)
	seen := map[string]bool{}
	var out []string
	add := func(m string) {
		if m != "" && m != "/" && !seen[m] {
			seen[m] = true
			out = append(out, m)
		}
	}
	var addSiblings func(dir string, depth int)
	addSiblings = func(dir string, depth int) {
		if depth > 64 {
			return
		}
		ents, err := os.ReadDir(dir)
		if err != nil {
			return
		}
		for _, e := range ents {
			child := filepath.Join(dir, e.Name())
			fi, err := os.Lstat(child)
			if err != nil {
				continue
			}
			if fi.Mode()&os.ModeSymlink != 0 {
				real, rerr := filepath.EvalSymlinks(child)
				if rerr != nil || real == "" {
					continue
				}
				rfi, rerr := os.Lstat(real)
				if rerr != nil || rfi.Mode()&os.ModeSymlink != 0 {
					continue
				}
				child, fi = real, rfi
			}
			if slices.ContainsFunc(ps, func(pr string) bool { return pr != "" && pr == child }) {
				continue
			}
			if slices.ContainsFunc(ps, func(pr string) bool { return pr != "" && sandbox.WithinDir(child, pr) }) {
				if fi.IsDir() {
					addSiblings(child, depth+1)
				}
				continue
			}
			add(child)
		}
	}
	for _, m := range maskForms(cands) {
		if m == "" || m == "/" {
			continue
		}
		if slices.ContainsFunc(ps, func(pr string) bool { return pr != "" && sandbox.WithinDir(pr, m) }) {
			continue
		}
		if slices.ContainsFunc(ps, func(pr string) bool { return pr != "" && sandbox.WithinDir(m, pr) }) {
			addSiblings(m, 0)
			continue
		}
		add(m)
	}
	sort.Slice(out, func(i, j int) bool {
		if len(out[i]) != len(out[j]) {
			return len(out[i]) < len(out[j])
		}
		return out[i] < out[j]
	})
	var pruned []string
	for _, m := range out {
		if !slices.ContainsFunc(pruned, func(q string) bool { return sandbox.WithinDir(q, m) }) {
			pruned = append(pruned, m)
		}
	}
	return pruned
}

// homeSpawnDir is the node's conventional ~/.spawn-node directory.
func homeSpawnDir(home string) string {
	if home == "" || !filepath.IsAbs(home) || filepath.Clean(home) == "/" {
		return ""
	}
	return filepath.Join(filepath.Clean(home), ".spawn-node")
}

// gateSensitiveMasksFor is gateSensitiveMasks plus the node root's own
// subdirectories, the Keep-agent socket directories, the custom
// CARGO_HOME's credential files (cargoHome is normalized with
// filepath.Abs so a relative path is not dropped by maskForms), and the
// ~/.spawn-node rule: when ~/.spawn-node is the node root (the shipped
// default) or holds the slot, it is not masked whole (that would hide the
// slot, mirror and other kept paths); its sensitive subdirectories are
// masked instead.
func gateSensitiveMasksFor(cfg Config, slotDir, mirror, seedSrc, timesSrc, webNM, cargoHome string, extra []string) []string {
	env := os.Environ()
	base := gateSensitiveMasks(cfg.Home, env, cfg.HerdrSocket, extra)
	hs := homeSpawnDir(cfg.Home)
	if hs != "" {
		holds := false
		for _, f := range maskForms([]string{hs}) {
			for _, t := range []string{cfg.Root, slotDir, mirror} {
				if t == "" {
					continue
				}
				for _, tf := range maskForms([]string{t}) {
					if sandbox.WithinDir(f, tf) {
						holds = true
					}
				}
			}
		}
		if holds {
			skip := maskForms([]string{hs})
			filtered := base[:0]
			for _, m := range base {
				if !slices.Contains(skip, m) {
					filtered = append(filtered, m)
				}
			}
			base = filtered
		}
	}
	protects := []string{slotDir, mirror, seedSrc, timesSrc, webNM}
	seen := map[string]bool{}
	var out []string
	add := func(ms []string) {
		for _, m := range ms {
			if m != "" && m != "/" && !seen[m] {
				seen[m] = true
				out = append(out, m)
			}
		}
	}
	add(base)
	if cargoHome != "" {
		if abs, err := filepath.Abs(cargoHome); err == nil {
			cargoHome = abs
		}
		cands := []string{
			filepath.Join(cargoHome, "credentials"),
			filepath.Join(cargoHome, "credentials.toml"),
		}
		if real := resolved(cargoHome); real != "" && real != cargoHome {
			cands = append(cands,
				filepath.Join(real, "credentials"),
				filepath.Join(real, "credentials.toml"))
		}
		add(maskForms(cands))
	}
	add(expandRootMasks(cfg.Root, protects))
	add(maskForms(customGuardianWorkdirs(cfg)))
	add(agentexec.KeepMaskDirs(cfg.KeepAgentSocket, cfg.Home, env))
	return out
}

// customGuardianWorkdirs is cfg.GuardianWorkdir when it is a clean absolute
// path outside <root>/guardian (that directory is already masked as a node
// root private subdir).
func customGuardianWorkdirs(cfg Config) []string {
	return customGuardianWorkdirsFor(cfg.Root, cfg.GuardianWorkdir)
}

// customGuardianWorkdirsFor is the clean absolute of workdirs outside
// <root>/guardian, deduplicated in order.
func customGuardianWorkdirsFor(root string, workdirs ...string) []string {
	var out []string
	seen := map[string]bool{}
	for _, gw := range workdirs {
		if gw == "" || !filepath.IsAbs(gw) || filepath.Clean(gw) == "/" {
			continue
		}
		gw = filepath.Clean(gw)
		if root != "" && filepath.IsAbs(root) {
			if guard := filepath.Join(filepath.Clean(root), "guardian"); sandbox.WithinDir(guard, gw) {
				continue
			}
		}
		if !seen[gw] {
			seen[gw] = true
			out = append(out, gw)
		}
	}
	return out
}
