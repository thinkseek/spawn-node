//go:build unix

package agentexec

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"
)

func verifySocketOwnerAndMode(sockPath string, checkParentDir bool) error {
	if sockPath == "" {
		return errors.New("empty socket path")
	}
	if checkParentDir {
		if err := verifyDirOwnerAndMode(filepath.Dir(sockPath)); err != nil {
			return err
		}
	}
	fi, err := os.Lstat(sockPath)
	if err != nil {
		return err
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return errors.New("socket path must not be a symlink")
	}
	if fi.Mode()&os.ModeSocket == 0 {
		return errors.New("path is not a unix socket")
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return errors.New("unable to inspect socket ownership")
	}
	uid := uint32(os.Getuid())
	if st.Uid != uid {
		return fmt.Errorf("socket %s owned by uid %d, want %d", sockPath, st.Uid, uid)
	}
	if fi.Mode().Perm()&0o077 != 0 {
		return fmt.Errorf("socket %s has insecure permissions %#o (want owner-only)", sockPath, fi.Mode().Perm())
	}
	return nil
}

func verifyDirOwnerAndMode(dir string) error {
	fi, err := os.Lstat(dir)
	if err != nil {
		return err
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("socket directory %s must not be a symlink", dir)
	}
	if !fi.IsDir() {
		return fmt.Errorf("socket parent %s is not a directory", dir)
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return errors.New("unable to inspect socket directory ownership")
	}
	uid := uint32(os.Getuid())
	if st.Uid != uid {
		return fmt.Errorf("socket directory %s owned by uid %d, want %d", dir, st.Uid, uid)
	}
	if fi.Mode().Perm()&0o077 != 0 {
		return fmt.Errorf("socket directory %s has insecure permissions %#o (want 0700)", dir, fi.Mode().Perm())
	}
	return nil
}

func defaultKillProcessGroup(pid int, sig syscall.Signal) error {
	if pid <= 1 || pid == os.Getpid() {
		return nil
	}
	err := syscall.Kill(-pid, sig)
	if errors.Is(err, syscall.ESRCH) {
		err = syscall.Kill(pid, sig)
	}
	if errors.Is(err, syscall.ESRCH) {
		return nil
	}
	return err
}
