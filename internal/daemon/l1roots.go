package daemon

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
)

// L1RootsFile (in the state directory) is every L1 root the node knew
// last (configured, held or retained), so a root removed from l1_roots
// while job directories are left on it is still masked after a restart.
const L1RootsFile = "l1-roots.json"

// loadL1Roots reads stateDir's L1RootsFile: none is no root; one that
// cannot be read or decoded is an error (the roots to mask unknown).
func loadL1Roots(stateDir string) ([]string, error) {
	b, err := os.ReadFile(filepath.Join(stateDir, L1RootsFile))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var roots []string
	if err := json.Unmarshal(b, &roots); err != nil {
		return nil, fmt.Errorf("%s: %w", L1RootsFile, err)
	}
	for _, r := range roots {
		if !filepath.IsAbs(r) {
			return nil, fmt.Errorf("%s: %q is not absolute", L1RootsFile, r)
		}
	}
	return roots, nil
}

// saveL1Roots writes roots to stateDir's L1RootsFile atomically (a
// synced temporary file renamed over it).
func saveL1Roots(stateDir string, roots []string) error {
	if roots == nil {
		roots = []string{}
	}
	b, err := json.Marshal(roots)
	if err != nil {
		return err
	}
	path := filepath.Join(stateDir, L1RootsFile)
	tmp := path + ".part"
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	_, err = f.Write(b)
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Rename(tmp, path)
	}
	if err != nil {
		_ = os.Remove(tmp)
	}
	return err
}

// jobDirsOccupied reports whether root's gate or agent job directory
// holds anything (a job's directory, one being swept); one not there is
// empty, one that cannot be read an error.
func jobDirsOccupied(root string) (bool, error) {
	for _, kind := range []string{"gate", "agent"} {
		ents, err := os.ReadDir(filepath.Join(root, "spawn-node", kind))
		switch {
		case errors.Is(err, os.ErrNotExist):
		case err != nil:
			return false, err
		case len(ents) > 0:
			return true, nil
		}
	}
	return false, nil
}

// retainFormerRoots keeps in the tiers (RetainRoot) every former L1 root
// (persisted, or the root of a job directory a lease or launch records)
// not configured now that still matters: a job directory a lease or
// launch records is on it, or its gate or agent directory holds
// something or cannot be read (fail closed: kept). One not there and
// referenced by none is dropped.
func (n *Node) retainFormerRoots(configured, persisted, jobDirs []string, logf func(string, ...any)) {
	refs := map[string]bool{}
	for _, d := range jobDirs {
		if r := n.Tiers.RootForPath(d); r != "" {
			refs[filepath.Clean(r)] = true
		}
	}
	cands := slices.Clone(persisted)
	for r := range refs {
		cands = append(cands, r)
	}
	slices.Sort(cands)
	for _, r := range slices.Compact(cands) {
		r = filepath.Clean(r)
		if slices.Contains(configured, r) {
			continue
		}
		occupied, err := jobDirsOccupied(r)
		if err != nil {
			logf("l1 roots: former root %s: %v: kept masked", r, err)
		}
		if refs[r] || occupied || err != nil {
			n.Tiers.RetainRoot(r)
		}
	}
}

// releaseDrainedRoots drops every retained former L1 root no lease's job
// directory is on and whose gate and agent directories are empty or gone
// (swept); it reports whether it dropped one.
func (n *Node) releaseDrainedRoots() bool {
	inForce := n.Tiers.Roots()
	used := map[string]bool{}
	for _, d := range n.Leases.JobDirs() {
		used[filepath.Clean(n.Tiers.RootForPath(d))] = true
	}
	changed := false
	for _, r := range n.Tiers.L1Roots() {
		if slices.Contains(inForce, r) || used[r] {
			continue
		}
		if occupied, err := jobDirsOccupied(r); err == nil && !occupied && n.Tiers.ReleaseRetainedRoot(r) {
			changed = true
		}
	}
	return changed
}

// persistL1Roots saves the tiers' L1 roots (L1RootsFile).
func (n *Node) persistL1Roots() {
	if n.stateDir == "" || n.Tiers == nil {
		return
	}
	if err := saveL1Roots(n.stateDir, n.Tiers.L1Roots()); err != nil && n.logf != nil {
		n.logf("l1 roots: %v", err)
	}
}
