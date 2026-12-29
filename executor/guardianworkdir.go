package executor

import (
	"path/filepath"
	"slices"
	"strings"
)

// initGuardianWorkdir seeds the Guardian workdir state at New.
func (e *Executor) initGuardianWorkdir(workdir string) {
	e.guardianInit = true
	if gw := normalizeGuardianWorkdir(workdir); gw != "" {
		e.guardianWorkdir = gw
		e.guardianSeen = map[string]bool{gw: true}
	}
}

func normalizeGuardianWorkdir(w string) string {
	w = strings.TrimSpace(w)
	if w == "" || !filepath.IsAbs(w) || filepath.Clean(w) == "/" {
		return ""
	}
	return filepath.Clean(w)
}

// SetGuardianWorkdir updates the Guardian workdir in force (a config
// reload); every workdir previously in force stays in the retired set,
// so neither an old nor a new guardian.workdir is ever unmasked.
func (e *Executor) SetGuardianWorkdir(workdir string) {
	if e == nil {
		return
	}
	w := normalizeGuardianWorkdir(workdir)
	e.guardianMu.Lock()
	defer e.guardianMu.Unlock()
	if e.guardianSeen == nil {
		e.guardianSeen = map[string]bool{}
	}
	if e.guardianWorkdir != "" {
		e.guardianSeen[e.guardianWorkdir] = true
	}
	e.guardianWorkdir = w
	e.guardianInit = true
	if w != "" {
		e.guardianSeen[w] = true
	}
}

// GuardianWorkdir is the Guardian workdir in force.
func (e *Executor) GuardianWorkdir() string {
	if e == nil {
		return ""
	}
	e.guardianMu.RLock()
	w := e.guardianWorkdir
	init := e.guardianInit
	e.guardianMu.RUnlock()
	if !init {
		return normalizeGuardianWorkdir(e.cfg.GuardianWorkdir)
	}
	return w
}

// GuardianWorkdirs is every Guardian workdir seen since boot (active and
// retired), sorted.
func (e *Executor) GuardianWorkdirs() []string {
	if e == nil {
		return nil
	}
	seen := map[string]bool{}
	if gw := normalizeGuardianWorkdir(e.cfg.GuardianWorkdir); gw != "" {
		seen[gw] = true
	}
	e.guardianMu.RLock()
	if e.guardianWorkdir != "" {
		seen[e.guardianWorkdir] = true
	}
	for w := range e.guardianSeen {
		if w != "" {
			seen[w] = true
		}
	}
	e.guardianMu.RUnlock()
	out := make([]string, 0, len(seen))
	for w := range seen {
		out = append(out, w)
	}
	slices.Sort(out)
	return out
}

// guardianWorkdirMasks are the custom Guardian workdir masks in force and
// retired, ready for a plan.
func (e *Executor) guardianWorkdirMasks() []string {
	return customGuardianWorkdirsFor(e.cfg.Root, e.GuardianWorkdirs()...)
}
