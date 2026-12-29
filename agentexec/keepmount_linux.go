//go:build linux

package agentexec

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/thinkseek/spawn-node/internal/safedir"
)

// keepOPath is Linux O_PATH (syscall does not export it on all Go releases).
const keepOPath = 0x200000

// keepPathMountID is the mount id of path, opened as an O_PATH descriptor
// (nofollow opens the final component itself, never a symlink target).
func keepPathMountID(path string, nofollow bool) (uint64, error) {
	flags := keepOPath | syscall.O_CLOEXEC
	if nofollow {
		flags |= syscall.O_NOFOLLOW
	}
	fd, err := syscall.Open(path, flags, 0)
	if err != nil {
		return 0, err
	}
	f := os.NewFile(uintptr(fd), path)
	defer f.Close()
	return safedir.MountID(f)
}

// keepMountIDsUsable reports whether /proc/self/fdinfo exposes mnt_id on
// this running system. Without it the /proc-independent inode checks in
// validateKeepLeaseHome still apply.
func keepMountIDsUsable() bool {
	fd, err := syscall.Open("/", keepOPath|syscall.O_CLOEXEC, 0)
	if err != nil {
		return false
	}
	f := os.NewFile(uintptr(fd), "/")
	defer f.Close()
	_, err = safedir.MountID(f)
	return err == nil
}

// walkKeepMountPath opens every existing path component from / down with
// O_PATH|O_NOFOLLOW and calls fn with its mount id. Missing trailing
// components end the walk.
func walkKeepMountPath(path string, fn func(component string, mnt uint64) error) error {
	clean := filepath.Clean(path)
	parts := strings.Split(strings.TrimPrefix(clean, "/"), "/")
	cur := "/"
	for _, part := range parts {
		if part == "" || part == "." {
			continue
		}
		cur = filepath.Join(cur, part)
		mnt, err := keepPathMountID(cur, true)
		if err != nil {
			if errors.Is(err, syscall.ENOENT) || errors.Is(err, syscall.ENOTDIR) {
				return nil
			}
			return fmt.Errorf("mount of %s: %w", cur, err)
		}
		if err := fn(cur, mnt); err != nil {
			return err
		}
	}
	return nil
}

// checkKeepLeaseMounts rejects, on Linux, a lease.Dir that is itself a
// foreign mount point (a bind mount or overlayfs mounted at lease.Dir) and
// any component strictly below lease.Dir of lease.Home or lease.APIKeyFile
// on a different mount than lease.Dir (nested bind mounts of a Keep root
// ancestor or descendant, or an overlayfs alias). leaseForms holds
// lease.Dir's lexical and canonical forms.
func checkKeepLeaseMounts(leaseDir string, leaseForms, paths []string) error {
	if leaseDir == "" || !keepMountIDsUsable() {
		return nil
	}
	leaseDir = filepath.Clean(leaseDir)
	leaseMnt, err := keepPathMountID(leaseDir, true)
	if err != nil {
		if errors.Is(err, syscall.ENOENT) || errors.Is(err, syscall.ENOTDIR) {
			return nil
		}
		return fmt.Errorf("lease dir %s: %w", leaseDir, err)
	}
	// Inspect every component of lease.Dir; a symlink ancestor is allowed
	// (it is opened as itself with O_NOFOLLOW), only an actual mount point
	// at lease.Dir is foreign.
	if err := walkKeepMountPath(leaseDir, func(string, uint64) error { return nil }); err != nil {
		return err
	}
	if parent := filepath.Dir(leaseDir); parent != leaseDir {
		// Follow a symlinked parent (a symlinked Keep root or data mount
		// is not a mount point at lease.Dir).
		parentMnt, perr := keepPathMountID(parent, false)
		switch {
		case perr == nil:
			if parentMnt != leaseMnt {
				return fmt.Errorf("lease dir %s is a mount point", leaseDir)
			}
		case !errors.Is(perr, syscall.ENOENT) && !errors.Is(perr, syscall.ENOTDIR):
			return fmt.Errorf("lease dir %s: parent mount: %w", leaseDir, perr)
		}
	}
	bases := []string{leaseDir}
	for _, b := range leaseForms {
		b = filepath.Clean(b)
		if b == "" || !filepath.IsAbs(b) || b == "/" {
			continue
		}
		found := false
		for _, have := range bases {
			if have == b {
				found = true
				break
			}
		}
		if !found {
			bases = append(bases, b)
		}
	}
	for _, p := range paths {
		if p == "" {
			continue
		}
		p = filepath.Clean(p)
		if !filepath.IsAbs(p) || p == "/" {
			continue
		}
		if err := walkKeepMountPath(p, func(cur string, mnt uint64) error {
			if mnt == leaseMnt {
				return nil
			}
			for _, base := range bases {
				if cur != base && withinDir(base, cur) {
					return fmt.Errorf("path %s component %s is on another mount than lease dir %s", p, cur, leaseDir)
				}
			}
			return nil
		}); err != nil {
			return err
		}
	}
	return nil
}
