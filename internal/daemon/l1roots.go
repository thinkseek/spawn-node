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
// that is not one (null and "" among them) is an error (the roots to
// mask unknown).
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
		// id: absent (none known), or a string that is an id (never
		// null, "" or another type).
		var e map[string]json.RawMessage
		if err := json.Unmarshal(raw, &e); err != nil {
			return nil, fmt.Errorf("%s: entry %d: %w", L1RootsFile, i, err)
		}
		var r persistedL1Root
		if err := json.Unmarshal(e["path"], &r.Path); err != nil || r.Path == "" || !filepath.IsAbs(r.Path) {
			return nil, fmt.Errorf("%s: entry %d: path %s is not an absolute path", L1RootsFile, i, e["path"])
		}
		if id, ok := e["id"]; ok {
			if err := json.Unmarshal(id, &r.ID); err != nil || !validRootID(r.ID) {
				return nil, fmt.Errorf("%s: %s: id %s is not an id", L1RootsFile, r.Path, id)
			}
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

// learnRootID records root's id (a change: L1RootsFile to be saved).
func (n *Node) learnRootID(root, id string) {
	n.l1Mu.Lock()
	defer n.l1Mu.Unlock()
	if n.l1IDs == nil {
		n.l1IDs = map[string]string{}
	}
	if old, ok := n.l1IDs[root]; !ok || old != id {
		n.l1IDs[root] = id
		n.l1Gen++
	}
}

// l1Unsaved reports a change L1RootsFile was not saved with yet (none
// since, or its save failed).
func (n *Node) l1Unsaved() bool {
	n.l1Mu.Lock()
	defer n.l1Mu.Unlock()
	return n.l1Gen != n.l1SavedGen
}

// openRoot opens root's spawn-node directory (openL1) as root's own disk:
// its id the one known; with none known yet, the id there (made when
// there is none) is adopted. Anything else (not mounted, an empty mount
// point, another disk, a separate mount at its gate or agent directory)
// is an error: never swept, never released.
func (n *Node) openRoot(root string) (*l1Handle, error) {
	h, err := openL1(root, n.fsOf)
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
// and agent directories are empty or gone (startup; a sweep asks the
// handles it holds: drainedHeld).
func (n *Node) drained(root string) bool {
	h, err := n.openRoot(root)
	if err != nil {
		return false
	}
	defer h.close()
	return drainedHeld(h)
}

// drainedHeld reports h's gate and agent directories (as held) empty or
// gone; none held (h nil: not its disk) is never drained.
func drainedHeld(h *l1Handle) bool {
	if h == nil {
		return false
	}
	occupied, err := h.occupied()
	return err == nil && !occupied
}

// checkConfiguredRoots, at startup before anything touches an L1 root,
// checks each configured root is its own disk (configuredRootID: its
// persisted id there, else an error that stops startup), makes its job
// directories (and an id for one never persisted with one) and learns
// its id.
func (n *Node) checkConfiguredRoots(configured []string, persisted []persistedL1Root) error {
	ids := map[string]string{}
	for _, p := range persisted {
		ids[p.Path] = p.ID
	}
	for _, r := range configured {
		r = filepath.Clean(r)
		id, err := n.configuredRootID(r, ids[r])
		if err != nil {
			return fmt.Errorf("l1_roots: %w", err)
		}
		n.learnRootID(r, id)
	}
	return nil
}

// retainFormerRoots, at startup (the configured roots checked:
// checkConfiguredRoots), keeps in the tiers (RetainRoot) every former L1
// root (persisted, or the root of a job directory a lease or launch
// records) not configured now unless it is drained (its own disk,
// nothing left on it) and no lease or launch records a job directory on
// it: a disk not mounted now, or one that cannot be read, stays masked.
func (n *Node) retainFormerRoots(configured []string, persisted []persistedL1Root, jobDirs []string, logf func(string, ...any)) error {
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
		n.l1Gen++
	}
}

// configuredRootID is configured root r's id at startup. One persisted
// (want) is checked first, nothing made: r's spawn-node directory there
// holding that id, else startup stops (its disk not mounted, an empty
// mount point, another disk: never stamped, never swept, L1RootsFile
// left as it is); only then are its job directories made. A root never
// persisted with an id gets its job directories and an id made now.
func (n *Node) configuredRootID(r, want string) (string, error) {
	if want != "" {
		h, err := openL1(r, n.fsOf)
		if err != nil {
			return "", fmt.Errorf("%s: expected disk id %s: %w", r, want, err)
		}
		id, err := h.readID()
		h.close()
		if err != nil || id != want {
			return "", fmt.Errorf("%s: expected disk id %s, found %q (%v): not its disk", r, want, id, err)
		}
	}
	if _, _, err := tiers.JobDirs([]string{r}); err != nil {
		return "", err
	}
	if want != "" {
		return want, nil
	}
	h, err := openL1(r, n.fsOf)
	if err != nil {
		return "", err
	}
	defer h.close()
	id, err := h.ensureID()
	if err != nil {
		return "", fmt.Errorf("%s: %w", r, err)
	}
	return id, nil
}

// releaseDrainedRoots drops every retained former L1 root no lease's job
// directory is on and that is drained as held (drainedHeld on its handle
// in handles: its own disk, opened once by this sweep; one with no handle
// stays retained); it reports whether it dropped one.
func (n *Node) releaseDrainedRoots(handles map[string]*l1Handle) bool {
	inForce := n.Tiers.Roots()
	used := map[string]bool{}
	for _, d := range n.Leases.JobDirs() {
		used[filepath.Clean(n.Tiers.RootForPath(d))] = true
	}
	changed := false
	for _, r := range n.Tiers.L1Roots() {
		if slices.Contains(inForce, r) || used[r] || !drainedHeld(handles[r]) {
			continue
		}
		if n.Tiers.ReleaseRetainedRoot(r) {
			n.forgetRoot(r)
			changed = true
		}
	}
	return changed
}

// persistL1Roots saves the tiers' L1 roots with their ids (L1RootsFile);
// the changes it saved are marked saved only once it succeeded.
func (n *Node) persistL1Roots() error {
	if n.stateDir == "" || n.Tiers == nil {
		return nil
	}
	n.l1Mu.Lock()
	gen := n.l1Gen
	n.l1Mu.Unlock()
	var out []persistedL1Root
	for _, r := range n.Tiers.L1Roots() {
		out = append(out, persistedL1Root{Path: r, ID: n.rootID(r)})
	}
	if err := saveL1Roots(n.stateDir, out); err != nil {
		return err
	}
	n.l1Mu.Lock()
	n.l1SavedGen = max(n.l1SavedGen, gen)
	n.l1Mu.Unlock()
	return nil
}
