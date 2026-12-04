//go:build linux

package sandbox

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"syscall"
)

// MountProbeHelper is the test-binary subcommand RunMountProbe serves.
const MountProbeHelper = "mount-probe"

// RunMountProbe is the body of `<test-binary> mount-probe`. It only runs
// inside the user+mount namespace ProbeUnprivilegedMount creates and
// attempts one tmpfs mount: the same primitive sandbox-init depends on.
// Exit 0 means unprivileged mounts work here; exit 2 means the kernel (or
// an LSM such as AppArmor's unprivileged-userns restriction) denies them.
func RunMountProbe() int {
	dir, err := os.MkdirTemp("", "sp-mount-probe-")
	if err != nil {
		fmt.Fprintln(os.Stderr, "mount probe:", err)
		return 2
	}
	defer os.RemoveAll(dir)
	if err := syscall.Mount("tmpfs", dir, "tmpfs", 0, "size=64k,mode=700"); err != nil {
		fmt.Fprintln(os.Stderr, "mount probe:", err)
		return 2
	}
	if err := syscall.Unmount(dir, 0); err != nil {
		fmt.Fprintln(os.Stderr, "mount probe:", err)
		return 2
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
// the exact namespace attributes Namespace.Start uses; a non-nil error
// means sandbox tests must skip on this machine.
func ProbeUnprivilegedMount() error {
	exe, err := os.Executable()
	if err != nil {
		return fmt.Errorf("sandbox mount probe: %w", err)
	}
	uid, gid := os.Getuid(), os.Getgid()
	cmd := &exec.Cmd{
		Path: exe,
		Args: []string{"spawn-node", MountProbeHelper},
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
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("sandbox mount probe failed: %w: %s", err, strings.TrimSpace(out.String()))
	}
	return nil
}
