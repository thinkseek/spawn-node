//go:build linux

package sandbox

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"syscall"
)

// MountProbeHelper is the test-binary subcommand RunMountProbe serves.
const MountProbeHelper = "mount-probe"

// mountProbeDeniedExit is the helper exit code that specifically means the
// kernel (or an LSM such as AppArmor's unprivileged-userns restriction)
// denied mount(2) inside the namespace. It is distinct from the generic
// failure exit (1) and the Go runtime/panic exit (2).
const mountProbeDeniedExit = 3

// ErrUnprivilegedMountDenied is returned by ProbeUnprivilegedMount only
// when the host specifically denies unprivileged mounts. Any other probe
// failure (bad executable, helper panic, cleanup failure, ...) is reported
// as a plain error that does NOT match this sentinel, so callers can skip
// only for the environmental denial and fail loudly on real defects.
var ErrUnprivilegedMountDenied = errors.New("unprivileged mounts denied")

// RunMountProbe is the body of `<test-binary> mount-probe <mountpoint>`.
// It only runs inside the user+mount namespace ProbeUnprivilegedMount
// creates and attempts one tmpfs mount at the parent-supplied mountpoint:
// the same primitive sandbox-init depends on. The parent owns and removes
// the mountpoint, so a failed unmount or a panic here leaves nothing
// behind. Exit codes: 0 success, 1 bad arguments or any non-denial error,
// 2 Go runtime/panic, mountProbeDeniedExit (3) an EPERM/EACCES mount
// denial.
func RunMountProbe() int {
	if len(os.Args) < 3 || os.Args[2] == "" {
		fmt.Fprintln(os.Stderr, "mount probe: missing mountpoint argument")
		return 1
	}
	dir := os.Args[2]
	if err := syscall.Mount("tmpfs", dir, "tmpfs", 0, "size=64k,mode=700"); err != nil {
		fmt.Fprintln(os.Stderr, "mount probe:", err)
		if errors.Is(err, syscall.EPERM) || errors.Is(err, syscall.EACCES) {
			return mountProbeDeniedExit
		}
		return 1
	}
	if err := syscall.Unmount(dir, 0); err != nil {
		fmt.Fprintln(os.Stderr, "mount probe:", err)
		return 1
	}
	return 0
}

// ProbeUnprivilegedMount reports whether this host lets an unprivileged
// process build the sandbox: a fresh user, mount and IPC namespace in
// which it actually holds mount capability. A clone-only check is not
// enough: locked-down CI kernels accept unshare(CLONE_NEWUSER|NEWNS) but
// reject mount(2) inside the namespace with EPERM/EACCES, so every
// sandbox test would fail at its first real mount instead of skipping.
// The probe re-executes the running test binary as MountProbeHelper with
// the exact namespace attributes Namespace.Start uses. The mountpoint
// directory is created here in the parent, which unconditionally removes
// it after the child exits even if the helper crashes or cannot unmount.
//
// An error wrapping ErrUnprivilegedMountDenied means the environment
// forbids these mounts (callers may skip); every other error is an
// unexpected defect and callers must fail the test.
func ProbeUnprivilegedMount() error {
	exe, err := os.Executable()
	if err != nil {
		return fmt.Errorf("sandbox mount probe: %w", err)
	}
	// umask 0077 in the ADR-012 CI job makes this 0o700; it is safe under
	// any umask because MkdirTemp itself is 0o700.
	dir, err := os.MkdirTemp("", "sp-mount-probe-")
	if err != nil {
		return fmt.Errorf("sandbox mount probe: %w", err)
	}
	defer os.RemoveAll(dir)
	uid, gid := os.Getuid(), os.Getgid()
	cmd := &exec.Cmd{
		Path: exe,
		Args: []string{"spawn-node", MountProbeHelper, dir},
		Env:  helperEnv(),
		SysProcAttr: &syscall.SysProcAttr{
			Cloneflags:                 syscall.CLONE_NEWUSER | syscall.CLONE_NEWNS | syscall.CLONE_NEWIPC,
			UidMappings:                []syscall.SysProcIDMap{{ContainerID: uid, HostID: uid, Size: 1}},
			GidMappings:                []syscall.SysProcIDMap{{ContainerID: gid, HostID: gid, Size: 1}},
			GidMappingsEnableSetgroups: false,
			AmbientCaps:                []uintptr{capSysAdmin, capSetpcap},
			Setpgid:                    true,
			Pdeathsig:                  syscall.SIGKILL,
		},
	}
	var out bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &out
	return classifyProbeError(cmd.Run(), out.String())
}

// classifyProbeError maps a probe child failure to either a sentinel
// wrapping ErrUnprivilegedMountDenied (an environmental mount denial) or a
// plain error (anything else, which callers must treat as a real failure).
func classifyProbeError(err error, output string) error {
	if err == nil {
		return nil
	}
	detail := strings.TrimSpace(output)
	// A clone/exec-level EPERM/EACCES (before the helper ever runs) is the
	// same environmental denial.
	if errors.Is(err, syscall.EPERM) || errors.Is(err, syscall.EACCES) {
		return fmt.Errorf("%w: %s", ErrUnprivilegedMountDenied, detail)
	}
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) && exitErr.ExitCode() == mountProbeDeniedExit {
		return fmt.Errorf("%w: %s", ErrUnprivilegedMountDenied, detail)
	}
	return fmt.Errorf("sandbox mount probe failed: %w: %s", err, detail)
}
