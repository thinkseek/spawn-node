//go:build linux

package sandbox

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"syscall"
	"testing"
)

// The denial exit must stay distinct from the generic error exit (1) and
// the Go runtime/panic exit (2).
func TestMountProbeExitCodes(t *testing.T) {
	if mountProbeDeniedExit != 3 {
		t.Fatalf("mountProbeDeniedExit = %d, want 3", mountProbeDeniedExit)
	}
	if mountProbeDeniedExit == 1 || mountProbeDeniedExit == 2 {
		t.Fatalf("denial exit %d collides with generic/panic exits", mountProbeDeniedExit)
	}
}

func realExitError(t *testing.T, code int) error {
	t.Helper()
	err := exec.Command("sh", "-c", fmt.Sprintf("exit %d", code)).Run()
	var exitErr *exec.ExitError
	if !errors.As(err, &exitErr) || exitErr.ExitCode() != code {
		t.Fatalf("expected ExitError code %d, got %v", code, err)
	}
	return err
}

func TestClassifyProbeError(t *testing.T) {
	denied := []error{
		fmt.Errorf("clone failed: %w", syscall.EPERM),
		fmt.Errorf("clone failed: %w", syscall.EACCES),
		realExitError(t, mountProbeDeniedExit),
	}
	for i, err := range denied {
		got := classifyProbeError(err, "probe output")
		if !errors.Is(got, ErrUnprivilegedMountDenied) {
			t.Fatalf("case %d: %v classified as %v, want ErrUnprivilegedMountDenied", i, err, got)
		}
	}

	plain := []error{
		realExitError(t, 1), // generic helper failure
		realExitError(t, 2), // runtime panic
		errors.New("fork/exec: something unrelated"),
		fmt.Errorf("wrap: %w", syscall.ENOENT),
	}
	for i, err := range plain {
		got := classifyProbeError(err, "probe output")
		if got == nil {
			t.Fatalf("case %d: nil error from %v", i, err)
		}
		if errors.Is(got, ErrUnprivilegedMountDenied) {
			t.Fatalf("case %d: %v must not match the denial sentinel, got %v", i, err, got)
		}
	}

	if got := classifyProbeError(nil, ""); got != nil {
		t.Fatalf("nil err classified as %v, want nil", got)
	}
}

// RunMountProbe must refuse to run without a parent-supplied mountpoint
// instead of creating directories in the child itself.
func TestRunMountProbeMissingArgument(t *testing.T) {
	orig := os.Args
	t.Cleanup(func() { os.Args = orig })

	os.Args = []string{"sandbox.test", MountProbeHelper}
	if got := RunMountProbe(); got != 1 {
		t.Fatalf("missing argument exit = %d, want 1", got)
	}
	os.Args = []string{"sandbox.test", MountProbeHelper, ""}
	if got := RunMountProbe(); got != 1 {
		t.Fatalf("empty argument exit = %d, want 1", got)
	}
}
