package executor

import (
	"path/filepath"
	"slices"
)

// SetFormerRoots sets the former L1 roots (no longer configured, still
// holding job directories) whose gate and agent job trees prewarm masks.
// It is safe for concurrent use with prewarmMasks; the slice is copied.
func (e *Executor) SetFormerRoots(roots []string) {
	if e == nil {
		return
	}
	clean := make([]string, 0, len(roots))
	for _, r := range roots {
		if r == "" {
			continue
		}
		clean = append(clean, filepath.Clean(r))
	}
	slices.Sort(clean)
	clean = slices.Compact(clean)
	if clean == nil {
		clean = []string{}
	}
	e.formerRootsMu.Lock()
	e.formerRoots = clean
	e.formerRootsInit = true
	e.formerRootsMu.Unlock()
}

// FormerRoots returns a copy of the former L1 roots in force.
func (e *Executor) FormerRoots() []string {
	if e == nil {
		return nil
	}
	e.formerRootsMu.RLock()
	defer e.formerRootsMu.RUnlock()
	if e.formerRootsInit {
		return slices.Clone(e.formerRoots)
	}
	return slices.Clone(e.cfg.FormerRoots)
}
