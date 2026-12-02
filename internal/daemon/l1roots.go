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
// last (configured, held or retained), each with its id (RootIDFile on
// its disk): a root removed from l1_roots while job directories are left
// on it is still masked after a restart, also while its disk is not
// mounted, and only that disk is ever swept as it.
const L1RootsFile = "l1-roots.json"

// persistedL1Root is one root of L1RootsFile: ID is its disk's id when
// known ("": never seen with its spawn-node directory).
type persistedL1Root struct {
	Path string `json:"path"`
	ID   string `json:"id,omitempty"`
}

// loadL1Roots reads stateDir's L1RootsFile: none is no root. One that
// cannot be read or decoded, null, holding an entry that is not an object
// (null among them), an empty or relative path, a path twice or an id
// that is not one is an error (the roots to mask unknown).
func loadL1Roots(stateDir string) ([]persistedL1Root, error) {
	b, err := os.ReadFile(filepath.Join(stateDir, L1RootsFile))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var raws []json.RawMessage
	if err := json.Unmarshal(b, &raws); err != nil {
		return nil, fmt.Errorf("%s: %w", L1RootsFile, err)
	}
	if raws == nil {
		return nil, fmt.Errorf("%s: expected JSON array, got null", L1RootsFile)
	}
	roots := make([]persistedL1Root, 0, len(raws))
	seen := map[string]bool{}
	for i, raw := range raws {
		if !bytes.HasPrefix(bytes.TrimSpace(raw), []byte("{")) {
			return nil, fmt.Errorf("%s: entry %d is not an object", L1RootsFile, i)
		}
		var r persistedL1Root
		if err := json.Unmarshal(raw, &r); err != nil {
			return nil, fmt.Errorf("%s: entry %d: %w", L1RootsFile, i, err)
		}
		if r.Path == "" || !filepath.IsAbs(r.Path) {
			return nil, fmt.Errorf("%s: %q is not an absolute path", L1RootsFile, r.Path)
		}
		if r.ID != "" && !validRootID(r.ID) {
			return nil, fmt.Errorf("%s: %s: %q is not an id", L1RootsFile, r.Path, r.ID)
		}
		r.Path = filepath.Clean(r.Path)
		if seen[r.Path] {
			return nil, fmt.Errorf("%s: %s listed twice", L1RootsFile, r.Path)
		}
		seen[r.Path] = true
		roots = append(roots, r)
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

// rootID is root's known id ("": none yet).
func (n *Node) rootID(root string) string {
	n.l1Mu.Lock()
	defer n.l1Mu.Unlock()
	return n.l1IDs[root]
}

// learnRootID records root's id (l1Dirty: L1RootsFile to be saved).
func (n *Node) learnRootID(root, id string) {
	n.l1Mu.Lock()
	defer n.l1Mu.Unlock()
	if n.l1IDs == nil {
		n.l1IDs = map[string]string{}
	}
	if n.l1IDs[root] != id {
		n.l1IDs[root] = id
		n.l1Dirty = true
	}
}

// takeL1Dirty reports (and clears) an id learnt since the last save.
func (n *Node) takeL1Dirty() bool {
	n.l1Mu.Lock()
	defer n.l1Mu.Unlock()
	d := n.l1Dirty
	n.l1Dirty = false
	return d
}

// openRoot opens root's spawn-node directory (openL1) as root's own disk:
// its id the one known; with none known yet, the id there (made when
// there is none) is adopted. Anything else (not mounted, an empty mount
// point, another disk, a separate mount at its gate or agent directory)
// is an error: never swept, never released.
func (n *Node) openRoot(root string) (*l1Handle, error) {
	h, err := openL1(root, n.devOf)
	if err != nil {
		return nil, err
	}
	want := n.rootID(root)
	var id string
	if want == "" {
		id, err = h.ensureID()
	} else {
		id, err = h.readID()
		if err == nil && id != want {
			err = fmt.Errorf("%s: id %q, not %q: another disk", h.path, id, want)
		}
	}
	if err != nil {
		h.close()
		return nil, err
	}
	if want == "" {
		n.learnRootID(root, id)
	}
	return h, nil
}

// drained reports a former L1 root on its own disk (openRoot) whose gate
// and agent directories are empty or gone.
func (n *Node) drained(root string) bool {
	h, err := n.openRoot(root)
	if err != nil {
		return false
	}
	defer h.close()
	occupied, err := h.occupied()
	return err == nil && !occupied
}

// retainFormerRoots, at startup, makes the configured roots' job
// directories and ids and learns them (an error stops startup), and keeps
// in the tiers (RetainRoot) every former L1 root (persisted, or the root
// of a job directory a lease or launch records) not configured now unless
// it is drained (its own disk, nothing left on it) and no lease or launch
// records a job directory on it: a disk not mounted now, or one that
// cannot be read, stays masked.
func (n *Node) retainFormerRoots(configured []string, persisted []persistedL1Root, jobDirs []string, logf func(string, ...any)) error {
	if _, _, err := tiers.JobDirs(configured); err != nil {
		return fmt.Errorf("l1_roots: %w", err)
	}
	ids := map[string]string{}
	for _, p := range persisted {
		ids[p.Path] = p.ID
	}
	for _, r := range configured {
		r = filepath.Clean(r)
		h, err := openL1(r, n.devOf)
		if err != nil {
			return fmt.Errorf("l1_roots: %w", err)
		}
		id, err := h.ensureID()
		h.close()
		if err != nil {
			return fmt.Errorf("l1_roots: %s: %w", r, err)
		}
		if want := ids[r]; want != "" && want != id {
			logf("l1 roots: %s is another disk now (id %s, was %s)", r, id, want)
		}
		n.learnRootID(r, id)
	}
	refs := map[string]bool{}
	for _, d := range jobDirs {
		if r := n.Tiers.RootForPath(d); r != "" {
			refs[filepath.Clean(r)] = true
		}
	}
	var cands []string
	for _, p := range persisted {
		cands = append(cands, p.Path)
		if !slices.Contains(configured, p.Path) && p.ID != "" {
			n.learnRootID(p.Path, p.ID) // as recorded: never the id of whatever is mounted there now
		}
	}
	for r := range refs {
		cands = append(cands, r)
	}
	slices.Sort(cands)
	for _, r := range slices.Compact(cands) {
		if slices.Contains(configured, r) {
			continue
		}
		// drained opens it: one with no id known adopts the id of its
		// spawn-node directory there now, if any (never one not there).
		if !n.drained(r) || refs[r] {
			n.Tiers.RetainRoot(r)
			continue
		}
		logf("l1 roots: former root %s drained: no longer masked", r)
		n.forgetRoot(r)
	}
	return nil
}

func (n *Node) forgetRoot(root string) {
	n.l1Mu.Lock()
	defer n.l1Mu.Unlock()
	if _, ok := n.l1IDs[root]; ok {
		delete(n.l1IDs, root)
		n.l1Dirty = true
	}
}

// releaseDrainedRoots drops every retained former L1 root no lease's job
// directory is on and that is drained (its own disk, its gate and agent
// directories empty or gone); it reports whether it dropped one.
func (n *Node) releaseDrainedRoots() bool {
	inForce := n.Tiers.Roots()
	used := map[string]bool{}
	for _, d := range n.Leases.JobDirs() {
		used[filepath.Clean(n.Tiers.RootForPath(d))] = true
	}
	changed := false
	for _, r := range n.Tiers.L1Roots() {
		if slices.Contains(inForce, r) || used[r] || !n.drained(r) {
			continue
		}
		if n.Tiers.ReleaseRetainedRoot(r) {
			n.forgetRoot(r)
			changed = true
		}
	}
	return changed
}

// persistL1Roots saves the tiers' L1 roots with their ids (L1RootsFile).
func (n *Node) persistL1Roots() error {
	if n.stateDir == "" || n.Tiers == nil {
		return nil
	}
	var out []persistedL1Root
	for _, r := range n.Tiers.L1Roots() {
		out = append(out, persistedL1Root{Path: r, ID: n.rootID(r)})
	}
	return saveL1Roots(n.stateDir, out)
}
