//go:build linux

package sandbox

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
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
			s.release()
			return nil, err
		}
	}
	for _, u := range plan.Untar {
		if err := add(u.Src, false); err != nil {
			s.release()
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
	lookup := map[string]string{}
	for i := range s.items {
		dst := filepath.Join(dir, strconv.Itoa(i))
		if err := bindHeld(s.items[i].held, dst); err != nil {
			return nil, err
		}
		if err := remountReadOnly(dst, dst); err != nil {
			return nil, err
		}
		s.bound = append(s.bound, dst)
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

// release unmounts the staged binds, closes the held handles and removes
// the private input directory from the slot. It is idempotent.
func (s *stagedInputs) release() {
	for _, d := range s.bound {
		_ = syscall.Unmount(d, syscall.MNT_DETACH)
	}
	s.bound = nil
	for _, it := range s.items {
		if it.held.fd >= 0 {
			syscall.Close(it.held.fd)
		}
	}
	s.items = nil
	if s.dir != "" {
		_ = os.RemoveAll(s.dir)
		s.dir = ""
	}
}
