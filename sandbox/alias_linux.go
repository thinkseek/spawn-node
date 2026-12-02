package sandbox

import (
	"errors"
	"fmt"
	"io/fs"
	"path/filepath"
	"slices"
	"syscall"
)

// CheckJailMaskAliases fails when a mount of this namespace shows a part
// of a mask (masks: resolved paths, each with every mount below it not in
// an exposed path; maskMounts) at a path an agent jail would show: one
// outside every mask (the jail binds / whole, read-only), or one at or
// below an exposed path (the jail's writable binds: what they hold stays
// visible however it is masked around them). An alias inside a mask and
// not in an exposed path is hidden by that mask. It reads every mask and
// alias as they are now (identify, reachable); one not reachable
// (EACCES) fails it, since what it shows cannot be known; only a mask or
// alias not there is left.
func CheckJailMaskAliases(masks, exposed []string) error {
	ms, err := readMountinfo()
	if err != nil {
		return err
	}
	var ex []string
	for _, x := range exposed {
		ex = append(ex, filepath.Clean(x))
		if r, err := filepath.EvalSymlinks(x); err == nil {
			ex = append(ex, r)
		}
	}
	inExposed := func(p string) bool {
		return slices.ContainsFunc(ex, func(x string) bool { return WithinDir(x, p) })
	}
	roots, err := identifyAll("mask", masks, ms)
	if err != nil {
		return err
	}
	ids := withMountsBelow(ms, roots, func(m fileID) bool { return inExposed(m.Path) })
	lookup := func(p string) (fileID, error) {
		if !inExposed(p) && slices.ContainsFunc(masks, func(m string) bool { return WithinDir(m, p) }) {
			return fileID{}, fs.ErrNotExist // hidden by its mask
		}
		id, err := reachable(p, ms)
		if errors.Is(err, fs.ErrPermission) || errors.Is(err, syscall.EPERM) {
			return fileID{}, fmt.Errorf("not reachable, so not known: %v", err)
		}
		return id, err
	}
	if err := visibleMaskAlias(maskAliases(ms, ids), lookup, nil); err != nil {
		return fmt.Errorf("jail mask alias: %w", err)
	}
	return nil
}
