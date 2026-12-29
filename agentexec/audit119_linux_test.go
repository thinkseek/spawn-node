//go:build linux

package agentexec

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

// keepBindAliasRun runs inside its own user and mount namespace, binds the
// KeepMaskDirs root over a path inside the lease's own directory (either
// the lease home itself or a component below lease.Dir when lease.Dir sits
// under the keep root), and prints whether validateKeepLeaseHome refuses
// the lease.
func keepBindAliasRun(args []string) int {
	if len(args) != 3 {
		fmt.Println("BAD-ARGS")
		return 2
	}
	mode, keepDir, leaseDir := args[0], args[1], args[2]
	if err := syscall.Mount("", "/", "", syscall.MS_REC|syscall.MS_PRIVATE, ""); err != nil {
		fmt.Println("MOUNT-FAILED", err)
		return 3
	}
	var home string
	switch mode {
	case "at-home", "bind-ancestor-at-home", "bind-descendant-at-home":
		home = filepath.Join(leaseDir, "home")
		if err := os.MkdirAll(home, 0o700); err != nil {
			fmt.Println("SETUP-FAILED", err)
			return 1
		}
		src := keepDir
		switch mode {
		case "bind-ancestor-at-home":
			src = filepath.Dir(keepDir)
		case "bind-descendant-at-home":
			src = filepath.Join(keepDir, "jobs")
			if err := os.MkdirAll(filepath.Join(src, "home"), 0o700); err != nil {
				fmt.Println("SETUP-FAILED", err)
				return 1
			}
		}
		if err := syscall.Mount(src, home, "", syscall.MS_BIND, ""); err != nil {
			fmt.Println("MOUNT-FAILED", err)
			return 3
		}
	case "below-lease":
		bind := filepath.Join(leaseDir, "bind")
		if err := os.MkdirAll(filepath.Join(bind, "sub"), 0o700); err != nil {
			fmt.Println("SETUP-FAILED", err)
			return 1
		}
		if err := syscall.Mount(keepDir, bind, "", syscall.MS_BIND, ""); err != nil {
			fmt.Println("MOUNT-FAILED", err)
			return 3
		}
		home = filepath.Join(bind, "sub")
	case "bind-descendant-at-dir":
		jobs := filepath.Join(keepDir, "jobs")
		if err := os.MkdirAll(filepath.Join(jobs, "home"), 0o700); err != nil {
			fmt.Println("SETUP-FAILED", err)
			return 1
		}
		if err := syscall.Mount(jobs, leaseDir, "", syscall.MS_BIND, ""); err != nil {
			fmt.Println("MOUNT-FAILED", err)
			return 3
		}
		home = filepath.Join(leaseDir, "home")
	default:
		fmt.Println("BAD-MODE")
		return 2
	}
	ex := &Executor{cfg: Config{
		Home:            filepath.Join(filepath.Dir(keepDir), "node-home"),
		KeepAgentSocket: filepath.Join(keepDir, "ka.sock"),
	}}
	if err := ex.validateKeepLeaseHome(&KeepLease{LeaseID: "l", Dir: leaseDir, Home: home}); err != nil {
		fmt.Println("REJECTED", err)
	} else {
		fmt.Println("ACCEPTED")
	}
	return 0
}

// Audit 119 P1-1: a bind-mount alias of a KeepMaskDirs root inside the
// lease's own directory is refused, not mistaken for the lease's allowed
// path below the keep root.
func TestKeepLeaseRejectsBindMountAliasOfKeepRootAudit119(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	for _, mode := range []string{"at-home", "below-lease"} {
		t.Run(mode, func(t *testing.T) {
			base, err := filepath.EvalSymlinks(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			keepDir := filepath.Join(base, "keep")
			if err := os.MkdirAll(keepDir, 0o700); err != nil {
				t.Fatal(err)
			}
			var leaseDir string
			if mode == "at-home" {
				leaseDir = filepath.Join(base, "lease")
				if err := os.MkdirAll(leaseDir, 0o700); err != nil {
					t.Fatal(err)
				}
			} else {
				leaseDir = filepath.Join(keepDir, "leases", "l1")
				if err := os.MkdirAll(leaseDir, 0o700); err != nil {
					t.Fatal(err)
				}
			}
			cmd := exec.Command(exe, "keep-bind-alias", mode, keepDir, leaseDir)
			cmd.SysProcAttr = &syscall.SysProcAttr{
				Cloneflags:                 syscall.CLONE_NEWUSER | syscall.CLONE_NEWNS,
				UidMappings:                []syscall.SysProcIDMap{{ContainerID: 0, HostID: os.Getuid(), Size: 1}},
				GidMappings:                []syscall.SysProcIDMap{{ContainerID: 0, HostID: os.Getgid(), Size: 1}},
				GidMappingsEnableSetgroups: false,
			}
			out, err := cmd.CombinedOutput()
			s := string(out)
			if strings.Contains(s, "MOUNT-FAILED") || (err != nil && len(out) == 0) {
				t.Skipf("user and mount namespaces unavailable here: %v: %s", err, s)
			}
			if err != nil {
				t.Fatalf("helper failed: %v: %s", err, s)
			}
			if !strings.Contains(s, "REJECTED") {
				t.Fatalf("bind-mount alias of keep root not rejected: %s", s)
			}
		})
	}
}

// Audit 134 P1-1: binding a Keep root's ancestor or descendant over a
// component below lease.Dir (including lease.Dir itself) is refused,
// both outside and inside the lease's own directory below a Keep root.
func TestKeepLeaseRejectsNestedBindMountsAudit134(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name      string
		mode      string
		underKeep bool
	}{
		{"ancestor bind at home under keep root", "bind-ancestor-at-home", true},
		{"ancestor bind at home", "bind-ancestor-at-home", false},
		{"descendant bind at home", "bind-descendant-at-home", false},
		{"descendant bind at home under keep root", "bind-descendant-at-home", true},
		{"descendant bind at lease dir", "bind-descendant-at-dir", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			base, err := filepath.EvalSymlinks(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			keepDir := filepath.Join(base, "keep")
			if err := os.MkdirAll(keepDir, 0o700); err != nil {
				t.Fatal(err)
			}
			var leaseDir string
			if tc.underKeep {
				leaseDir = filepath.Join(keepDir, "leases", "l1")
			} else {
				leaseDir = filepath.Join(base, "lease")
			}
			if err := os.MkdirAll(leaseDir, 0o700); err != nil {
				t.Fatal(err)
			}
			cmd := exec.Command(exe, "keep-bind-alias", tc.mode, keepDir, leaseDir)
			cmd.SysProcAttr = &syscall.SysProcAttr{
				Cloneflags:                 syscall.CLONE_NEWUSER | syscall.CLONE_NEWNS,
				UidMappings:                []syscall.SysProcIDMap{{ContainerID: 0, HostID: os.Getuid(), Size: 1}},
				GidMappings:                []syscall.SysProcIDMap{{ContainerID: 0, HostID: os.Getgid(), Size: 1}},
				GidMappingsEnableSetgroups: false,
			}
			out, err := cmd.CombinedOutput()
			s := string(out)
			if strings.Contains(s, "MOUNT-FAILED") || (err != nil && len(out) == 0) {
				t.Skipf("user and mount namespaces unavailable here: %v: %s", err, s)
			}
			if err != nil {
				t.Fatalf("helper failed: %v: %s", err, s)
			}
			if !strings.Contains(s, "REJECTED") {
				t.Fatalf("nested bind-mount alias not rejected: %s", s)
			}
		})
	}
}
