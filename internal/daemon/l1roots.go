package daemon

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"syscall"

	"github.com/thinkseek/spawn-node/tiers"
)

// L1RootsFile (in the state directory) is every L1 root the node knew
// last (configured, held or retained), each with the device of the
// filesystem it was on: a root removed from l1_roots while job
// directories are left on it is still masked after a restart, also while
// its disk is not mounted.
const L1RootsFile = "l1-roots.json"

// persistedL1Root is one root of L1RootsFile: Dev is its filesystem's
// device when known (nil: never seen mounted).
type persistedL1Root struct {
	Path string  `json:"path"`
	Dev  *uint64 `json:"dev,omitempty"`
}

// loadL1Roots reads stateDir's L1RootsFile: none is no root; one that
// cannot be read or decoded, null, or holding an empty or relative path
// is an error (the roots to mask unknown).
func loadL1Roots(stateDir string) ([]persistedL1Root, error) {
	b, err := os.ReadFile(filepath.Join(stateDir, L1RootsFile))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if !bytes.HasPrefix(bytes.TrimSpace(b), []byte("[")) {
		return nil, fmt.Errorf("%s: expected JSON array", L1RootsFile)
	}
	var roots []persistedL1Root
	if err := json.Unmarshal(b, &roots); err != nil {
		return nil, fmt.Errorf("%s: %w", L1RootsFile, err)
	}
	for _, r := range roots {
		if r.Path == "" || !filepath.IsAbs(r.Path) {
			return nil, fmt.Errorf("%s: %q is not an absolute path", L1RootsFile, r.Path)
		}
	}
	return roots, nil
}

// saveL1Roots writes roots to stateDir's L1RootsFile atomically: a
// synced temporary file renamed over it, then the directory synced.
func saveL1Roots(stateDir string, roots []persistedL1Root) error {
	if roots == nil {
		roots = []persistedL1Root{}
	}
	b, err := json.Marshal(roots)
	if err != nil {
		return err
	}
	path := filepath.Join(stateDir, L1RootsFile)
	tmp := path + ".part"
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC|syscall.O_NOFOLLOW, 0o600)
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
		return err
	}
	d, err := os.Open(stateDir)
	if err != nil {
		return err
	}
	err = d.Sync()
	if cerr := d.Close(); err == nil {
		err = cerr
	}
	return err
}

// statRootDev is the device of the filesystem root is on now
// (n.rootDev when set: tests).
func (n *Node) statRootDev(root string) (uint64, error) {
	if n.rootDev != nil {
		return n.rootDev(root)
	}
	fi, err := os.Stat(root)
	if err != nil {
		return 0, err
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, fmt.Errorf("%s: no device", root)
	}
	return uint64(st.Dev), nil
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

// onItsDisk reports a former L1 root is there, on the filesystem it was
// on: its device now is want (when recorded), else its spawn-node
// directory is there. Anything else (not mounted, an empty mount point,
// another disk) is not its disk: never swept, never released.
func (n *Node) onItsDisk(root string, want *uint64) bool {
	cur, err := n.statRootDev(root)
	if err != nil {
		return false
	}
	if want != nil {
		return cur == *want
	}
	_, err = os.Stat(filepath.Join(root, "spawn-node"))
	return err == nil
}

// drained reports a former L1 root on its disk (onItsDisk) whose gate
// and agent directories are empty or gone.
func (n *Node) drained(root string, want *uint64) bool {
	if !n.onItsDisk(root, want) {
		return false
	}
	occupied, err := jobDirsOccupied(root)
	return err == nil && !occupied
}

// rootDevOf is root's recorded device (nil: none).
func (n *Node) rootDevOf(root string) *uint64 {
	n.l1Mu.Lock()
	defer n.l1Mu.Unlock()
	return n.l1Devs[root]
}

// noteRootDev records root's device when root is one with its spawn-node
// directory there now (a former root seen mounted), unless one is known.
func (n *Node) noteRootDev(root string) {
	n.l1Mu.Lock()
	_, known := n.l1Devs[root]
	n.l1Mu.Unlock()
	if known {
		return
	}
	var dev *uint64
	if _, err := os.Lstat(filepath.Join(root, "spawn-node")); err == nil {
		if d, err := n.statRootDev(root); err == nil {
			dev = &d
		}
	}
	n.l1Mu.Lock()
	if _, known := n.l1Devs[root]; !known {
		n.l1Devs[root] = dev
	}
	n.l1Mu.Unlock()
}

// retainFormerRoots, at startup, makes the configured roots' job
// directories and records their devices (an error stops startup), and
// keeps in the tiers (RetainRoot) every former L1 root (persisted, or the
// root of a job directory a lease or launch records) not configured now
// unless it is drained (on its disk, nothing left on it) and no lease or
// launch records a job directory on it: a disk not mounted now, or one
// that cannot be read, stays masked.
func (n *Node) retainFormerRoots(configured []string, persisted []persistedL1Root, jobDirs []string, logf func(string, ...any)) error {
	n.l1Mu.Lock()
	if n.l1Devs == nil {
		n.l1Devs = map[string]*uint64{}
	}
	n.l1Mu.Unlock()
	if _, _, err := tiers.JobDirs(configured); err != nil {
		return fmt.Errorf("l1_roots: %w", err)
	}
	for _, r := range configured {
		d, err := n.statRootDev(r)
		if err != nil {
			return fmt.Errorf("l1_roots: %w", err)
		}
		n.l1Mu.Lock()
		n.l1Devs[filepath.Clean(r)] = &d
		n.l1Mu.Unlock()
	}
	refs := map[string]bool{}
	for _, d := range jobDirs {
		if r := n.Tiers.RootForPath(d); r != "" {
			refs[filepath.Clean(r)] = true
		}
	}
	var cands []string
	for _, p := range persisted {
		r := filepath.Clean(p.Path)
		cands = append(cands, r)
		if !slices.Contains(configured, r) {
			n.l1Mu.Lock()
			n.l1Devs[r] = p.Dev // as recorded: never the device of whatever is mounted there now
			n.l1Mu.Unlock()
		}
	}
	for r := range refs {
		cands = append(cands, r)
		n.noteRootDev(r)
	}
	slices.Sort(cands)
	for _, r := range slices.Compact(cands) {
		if slices.Contains(configured, r) {
			continue
		}
		if refs[r] || !n.drained(r, n.rootDevOf(r)) {
			n.Tiers.RetainRoot(r)
			continue
		}
		logf("l1 roots: former root %s drained: no longer masked", r)
		n.l1Mu.Lock()
		delete(n.l1Devs, r)
		n.l1Mu.Unlock()
	}
	return nil
}

// sweepableRoots are the L1 roots a sweep may touch: those in force, and
// each other one (held or retained) only on its disk (onItsDisk).
func (n *Node) sweepableRoots() []string {
	inForce := n.Tiers.Roots()
	var out []string
	for _, r := range n.Tiers.L1Roots() {
		if slices.Contains(inForce, r) {
			out = append(out, r)
			continue
		}
		n.noteRootDev(r)
		if n.onItsDisk(r, n.rootDevOf(r)) {
			out = append(out, r)
		}
	}
	return out
}

// releaseDrainedRoots drops every retained former L1 root no lease's job
// directory is on and that is drained (on its disk, its gate and agent
// directories empty or gone); it reports whether it dropped one.
func (n *Node) releaseDrainedRoots() bool {
	inForce := n.Tiers.Roots()
	used := map[string]bool{}
	for _, d := range n.Leases.JobDirs() {
		used[filepath.Clean(n.Tiers.RootForPath(d))] = true
	}
	changed := false
	for _, r := range n.Tiers.L1Roots() {
		if slices.Contains(inForce, r) || used[r] || !n.drained(r, n.rootDevOf(r)) {
			continue
		}
		if n.Tiers.ReleaseRetainedRoot(r) {
			n.l1Mu.Lock()
			delete(n.l1Devs, r)
			n.l1Mu.Unlock()
			changed = true
		}
	}
	return changed
}

// persistL1Roots saves the tiers' L1 roots with their devices
// (L1RootsFile).
func (n *Node) persistL1Roots() error {
	if n.stateDir == "" || n.Tiers == nil {
		return nil
	}
	var out []persistedL1Root
	for _, r := range n.Tiers.L1Roots() {
		n.noteRootDev(r)
		out = append(out, persistedL1Root{Path: r, Dev: n.rootDevOf(r)})
	}
	return saveL1Roots(n.stateDir, out)
}
