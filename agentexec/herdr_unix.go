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
	// herdr-core binds UDS sockets under a private 0700 directory without chmodding the socket;
	// reject group/other write bits (022) while allowing default umask-022 sockets (0755).
	if fi.Mode().Perm()&0o022 != 0 {
		return fmt.Errorf("socket %s has insecure group/other write permissions %#o", sockPath, fi.Mode().Perm())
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

func defaultKillProcessGroup(pid int, expectedStartID string, sig syscall.Signal) error {
	return killProcessGroupWithStartFn(pid, expectedStartID, sig, processStartID)
}

// processAlive is kill(pid, 0): the process exists (EPERM: it exists but
// belongs to someone else, which still means the PID is taken), and it has
// not exited into a zombie (Linux /proc state Z, X or x).
func processAlive(pid int) bool {
	if pid <= 1 {
		return false
	}
	if err := syscall.Kill(pid, 0); err != nil && !errors.Is(err, syscall.EPERM) {
		return false
	}
	return !processExited(pid)
}

func killProcessGroupWithStartFn(pid int, expectedStartID string, sig syscall.Signal, startFn func(int) (string, bool)) error {
	if pid <= 1 || pid == os.Getpid() {
		return fmt.Errorf("agentexec: refuse to signal invalid/self pid %d", pid)
	}
	if expectedStartID == "" {
		return fmt.Errorf("agentexec: refuse to signal pid %d without start-time identity", pid)
	}
	selfPGID, err := syscall.Getpgid(0)
	if err != nil {
		return fmt.Errorf("agentexec: getpgid(0): %w", err)
	}
	targetPGID, err := syscall.Getpgid(pid)
	if err != nil {
		if errors.Is(err, syscall.ESRCH) {
			return nil
		}
		return fmt.Errorf("agentexec: getpgid(%d): %w", pid, err)
	}
	if targetPGID != pid {
		return fmt.Errorf("agentexec: refuse to signal pid %d: not process group leader (pgid=%d)", pid, targetPGID)
	}
	if targetPGID == selfPGID {
		return fmt.Errorf("agentexec: refuse to signal spawn-node own process group %d", selfPGID)
	}
	if startFn == nil {
		return fmt.Errorf("agentexec: refuse to signal pid %d: missing start-time probe", pid)
	}
	curStart, ok := startFn(pid)
	if !ok || curStart != expectedStartID {
		return fmt.Errorf("agentexec: refuse to signal pid %d: start-time mismatch (%q/%t != %q)", pid, curStart, ok, expectedStartID)
	}
	if err := syscall.Kill(-pid, sig); err != nil && !errors.Is(err, syscall.ESRCH) {
		return err
	}
	return nil
}
