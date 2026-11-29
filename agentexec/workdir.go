package agentexec

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"

	"github.com/thinkseek/spawn-node/proto"
)

// Agent workdir confinement: a grant's working_dir must resolve inside
// work_root and never overlap the node's forbidden roots (state, CAS).

func withinDir(base, candidate string) bool {
	rel, err := filepath.Rel(base, candidate)
	if err != nil {
		return false
	}
	return rel == "." || (rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)))
}

func withinDirFold(base, candidate string) bool {
	return withinDir(strings.ToLower(filepath.Clean(base)), strings.ToLower(filepath.Clean(candidate)))
}

func pathMatchesOrInside(base, candidate string) bool {
	if withinDir(base, candidate) {
		return true
	}
	if runtime.GOOS == "darwin" && withinDirFold(base, candidate) {
		return true
	}
	return false
}

func sameFileOrAncestor(frPath, candidate string) bool {
	frFI, err := os.Stat(frPath)
	if err != nil {
		return false
	}
	cur := filepath.Clean(candidate)
	for {
		if curFI, err := os.Stat(cur); err == nil && os.SameFile(frFI, curFI) {
			return true
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			break
		}
		cur = parent
	}
	return false
}

func (e *Executor) checkNotForbidden(candidate string) error {
	for _, fr := range e.cfg.ForbiddenRoots {
		if fr == "" {
			continue
		}
		absFR, err := filepath.Abs(fr)
		if err != nil {
			continue
		}
		if pathMatchesOrInside(absFR, candidate) || sameFileOrAncestor(absFR, candidate) {
			return fmt.Errorf("workdir %q overlaps forbidden directory %q", candidate, absFR)
		}
		if realFR, err := filepath.EvalSymlinks(absFR); err == nil {
			if pathMatchesOrInside(realFR, candidate) || sameFileOrAncestor(realFR, candidate) {
				return fmt.Errorf("workdir %q resolves inside forbidden directory %q", candidate, realFR)
			}
		}
	}
	return nil
}

func (e *Executor) checkWorkRootDoesNotContainForbidden(base string) error {
	for _, fr := range e.cfg.ForbiddenRoots {
		if fr == "" {
			continue
		}
		absFR, err := filepath.Abs(fr)
		if err != nil {
			continue
		}
		if pathMatchesOrInside(base, absFR) || sameFileOrAncestor(base, absFR) {
			return fmt.Errorf("work_root %q must not contain forbidden directory %q", base, absFR)
		}
		if realFR, err := filepath.EvalSymlinks(absFR); err == nil && (pathMatchesOrInside(base, realFR) || sameFileOrAncestor(base, realFR)) {
			return fmt.Errorf("work_root %q must not contain forbidden directory %q", base, realFR)
		}
	}
	return nil
}

func (e *Executor) resolveWorkDir(g *proto.Grant, in proto.AgentGrantInputs) (string, error) {
	base := e.cfg.WorkRoot
	if base == "" {
		base = filepath.Join(os.TempDir(), "spawn-agent-work")
	}
	absBase, err := filepath.Abs(base)
	if err != nil {
		return "", err
	}
	if err := e.checkNotForbidden(absBase); err != nil {
		return "", err
	}
	if err := e.checkWorkRootDoesNotContainForbidden(absBase); err != nil {
		return "", err
	}
	if err := os.MkdirAll(absBase, 0o700); err != nil {
		return "", err
	}
	realBase, err := filepath.EvalSymlinks(absBase)
	if err != nil {
		return "", err
	}
	if err := e.checkNotForbidden(realBase); err != nil {
		return "", err
	}
	if err := e.checkWorkRootDoesNotContainForbidden(realBase); err != nil {
		return "", err
	}

	var target string
	if in.WorkingDir == "" {
		target = filepath.Join(realBase, g.JobID+"."+strconv.FormatUint(g.LeaseEpoch, 10))
	} else {
		cleaned := filepath.Clean(in.WorkingDir)
		if filepath.IsAbs(cleaned) {
			switch {
			case withinDir(absBase, cleaned):
				rel, err := filepath.Rel(absBase, cleaned)
				if err != nil {
					return "", err
				}
				target = filepath.Join(realBase, rel)
			case withinDir(realBase, cleaned):
				target = cleaned
			default:
				return "", fmt.Errorf("working_dir %q escapes configured work_root %q", in.WorkingDir, realBase)
			}
		} else {
			target = filepath.Join(realBase, cleaned)
			if !withinDir(realBase, target) {
				return "", fmt.Errorf("working_dir %q traverses outside work_root %q", in.WorkingDir, realBase)
			}
		}
	}

	if err := e.checkExistingAncestorsWithin(realBase, target); err != nil {
		return "", err
	}
	if err := os.MkdirAll(target, 0o700); err != nil {
		return "", err
	}
	realTarget, err := filepath.EvalSymlinks(target)
	if err != nil {
		return "", err
	}
	if !withinDir(realBase, realTarget) {
		return "", fmt.Errorf("working_dir %q resolved via symlink outside work_root", in.WorkingDir)
	}
	if err := e.checkNotForbidden(realTarget); err != nil {
		return "", err
	}
	return realTarget, nil
}

func (e *Executor) checkExistingAncestorsWithin(realBase, target string) error {
	cur := filepath.Clean(target)
	var tail []string
	for {
		if _, err := os.Lstat(cur); err == nil {
			resolved, rerr := filepath.EvalSymlinks(cur)
			if rerr != nil {
				return rerr
			}
			full := resolved
			for i := len(tail) - 1; i >= 0; i-- {
				full = filepath.Join(full, tail[i])
			}
			if !withinDir(realBase, full) {
				return fmt.Errorf("working_dir symlink ancestor %q escapes work_root %q", cur, realBase)
			}
			return e.checkNotForbidden(full)
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			break
		}
		tail = append(tail, filepath.Base(cur))
		cur = parent
	}
	return nil
}
