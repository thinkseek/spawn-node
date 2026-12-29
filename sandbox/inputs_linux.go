//go:build linux

package sandbox

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"syscall"
)

// stagedInputs holds the populate inputs (controller tree CAS root and
// controller pack files) opened once before any shield or mask is mounted.
// The trusted helper reads them to fill the slot before the gate starts, so
// the gate itself never needs the CAS or tarball sources readable later.
type stagedInputs struct {
	items []stagedInput
	dir   string
	bound []string

	// Test seams; nil uses the real syscall/package functions.
	bind    func(h heldTarget, dst string) error
	remount func(dst, statPath string) error
	unmount func(target string, flags int) error
	mounts  func() ([]mountEntry, error)
}

type stagedInput struct {
	target string
	held   heldTarget
}

// openStagedInputs opens every Untar.Src and Materialize.CASRoot as it is
// now, before shields hide anything below the node's home.
func openStagedInputs(plan *Plan) (*stagedInputs, error) {
	s := &stagedInputs{}
	seen := map[string]bool{}
	add := func(src string, rejectSymlink bool) error {
		if src == "" {
			return fmt.Errorf("empty populate input source")
		}
		c := filepath.Clean(src)
		if seen[c] {
			return nil
		}
		seen[c] = true
		if rejectSymlink {
			fi, err := os.Lstat(c)
			if err != nil {
				return err
			}
			if fi.Mode()&os.ModeSymlink != 0 || !fi.IsDir() {
				return fmt.Errorf("%s: not a plain directory", c)
			}
		}
		real, err := filepath.EvalSymlinks(c)
		if err != nil {
			return err
		}
		fd, err := syscall.Open(real, oPath|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
		if err != nil {
			return &os.PathError{Op: "open", Path: real, Err: err}
		}
		var st syscall.Stat_t
		if err := syscall.Fstat(fd, &st); err != nil {
			syscall.Close(fd)
			return err
		}
		mode := st.Mode & syscall.S_IFMT
		if mode != syscall.S_IFDIR && mode != syscall.S_IFREG {
			syscall.Close(fd)
			return fmt.Errorf("%s: not a directory or regular file", real)
		}
		s.items = append(s.items, stagedInput{target: c, held: heldTarget{fd: fd, dir: mode == syscall.S_IFDIR}})
		return nil
	}
	for _, m := range plan.Materialize {
		if err := add(m.CASRoot, true); err != nil {
			s.releaseBestEffort()
			return nil, err
		}
	}
	for _, u := range plan.Untar {
		if err := add(u.Src, false); err != nil {
			s.releaseBestEffort()
			return nil, err
		}
	}
	return s, nil
}

// prepare binds the held inputs inside the (already mounted) slot and
// returns a copy of plan whose populate sources point at those binds.
func (s *stagedInputs) prepare(plan *Plan) (*Plan, error) {
	if len(s.items) == 0 {
		return plan, nil
	}
	dir := plan.at(".spawn-node-inputs")
	if err := os.Mkdir(dir, 0o700); err != nil {
		return nil, err
	}
	s.dir = dir
	bind := s.bind
	if bind == nil {
		bind = bindHeld
	}
	lookup := map[string]string{}
	for i := range s.items {
		dst := filepath.Join(dir, strconv.Itoa(i))
		if err := bind(s.items[i].held, dst); err != nil {
			return nil, err
		}
		// Record the bind before the read-only remount (which can fail) so a
		// later release always unmounts it before removing s.dir and never
		// traverses a still-mounted host CAS/source directory.
		s.bound = append(s.bound, dst)
		if err := s.lockStagedReadOnly(dst); err != nil {
			return nil, err
		}
		lookup[s.items[i].target] = dst
	}
	cp := *plan
	cp.Untar = append([]Untar(nil), plan.Untar...)
	for i := range cp.Untar {
		if dst, ok := lookup[filepath.Clean(cp.Untar[i].Src)]; ok {
			cp.Untar[i].Src = dst
		}
	}
	cp.Materialize = append([]Materialize(nil), plan.Materialize...)
	for i := range cp.Materialize {
		if dst, ok := lookup[filepath.Clean(cp.Materialize[i].CASRoot)]; ok {
			cp.Materialize[i].CASRoot = dst
		}
	}
	return &cp, nil
}

// stagedRemountTargets returns dst and every topmost mount at or below dst,
// deepest first, so a recursive bind's writable submounts are remounted
// read-only alongside the bind itself.
func stagedRemountTargets(ms []mountEntry, dst string) []string {
	clean := filepath.Clean(dst)
	prefix := strings.TrimSuffix(clean, "/") + "/"
	seen := map[string]bool{}
	var out []string
	for _, m := range topmostMounts(ms) {
		mp := filepath.Clean(m.MountPoint)
		if mp == clean || strings.HasPrefix(mp, prefix) {
			if !seen[mp] {
				seen[mp] = true
				out = append(out, mp)
			}
		}
	}
	if !seen[clean] {
		out = append(out, clean)
	}
	sort.SliceStable(out, func(a, b int) bool {
		da := strings.Count(out[a], "/")
		db := strings.Count(out[b], "/")
		if da != db {
			return da > db
		}
		return len(out[a]) > len(out[b])
	})
	return out
}

// stagedMountWritableOn reports the first topmost mount at or below dst that
// is still writable.
func stagedMountWritableOn(ms []mountEntry, dst string) (string, bool) {
	clean := filepath.Clean(dst)
	prefix := strings.TrimSuffix(clean, "/") + "/"
	for _, m := range topmostMounts(ms) {
		mp := filepath.Clean(m.MountPoint)
		if (mp == clean || strings.HasPrefix(mp, prefix)) && m.Writable {
			return mp, true
		}
	}
	return "", false
}

// lockStagedReadOnly remounts a staged bind and every submount beneath it
// read-only (a recursive bind replicates writable submounts from the host),
// failing closed if any target cannot be remounted or remains writable.
func (s *stagedInputs) lockStagedReadOnly(dst string) error {
	mounts := s.mounts
	if mounts == nil {
		mounts = readMountinfo
	}
	remount := s.remount
	if remount == nil {
		remount = remountReadOnly
	}
	ms, err := mounts()
	if err != nil {
		return err
	}
	for _, mp := range stagedRemountTargets(ms, dst) {
		if err := remount(mp, mp); err != nil {
			return fmt.Errorf("staged input %s read-only: %w", mp, err)
		}
	}
	ms, err = mounts()
	if err != nil {
		return err
	}
	if mp, writable := stagedMountWritableOn(ms, dst); writable {
		return fmt.Errorf("staged input %s remains writable after read-only remount", mp)
	}
	return nil
}

// release unmounts the staged binds, closes the held handles and removes
// the private input directory from the slot. It is idempotent. If any
// unmount fails (other than an already absent mount) the directory is left
// in place: os.RemoveAll must never traverse a still-mounted bind into the
// host CAS/source tree.
func (s *stagedInputs) release() error {
	unmount := s.unmount
	if unmount == nil {
		unmount = func(target string, flags int) error {
			return syscall.Unmount(target, flags)
		}
	}
	var errs []error
	for _, d := range s.bound {
		if err := unmount(d, syscall.MNT_DETACH); err != nil &&
			!errors.Is(err, syscall.EINVAL) && !errors.Is(err, syscall.ENOENT) {
			errs = append(errs, fmt.Errorf("unmount staged input %s: %w", d, err))
		}
	}
	s.bound = nil
	for _, it := range s.items {
		if it.held.fd >= 0 {
			syscall.Close(it.held.fd)
		}
	}
	s.items = nil
	if s.dir != "" {
		dir := s.dir
		s.dir = ""
		if len(errs) == 0 {
			_ = os.RemoveAll(dir)
		}
	}
	return errors.Join(errs...)
}

// releaseBestEffort is release for deferred cleanup: an unmount failure is
// reported by the explicit release caller, while a defer cannot return it.
func (s *stagedInputs) releaseBestEffort() { _ = s.release() }
