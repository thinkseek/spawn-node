//go:build linux

package sandbox

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

func stagedMountinfo(slot, dst string, dstHasSubmount bool, writable bool) string {
	opts := "ro"
	if writable {
		opts = "rw"
	}
	var b strings.Builder
	fmt.Fprintf(&b, "1 0 8:1 / / %s - ext4 /dev/sda1 rw\n", opts)
	fmt.Fprintf(&b, "2 1 0:10 / %s %s - tmpfs tmpfs rw\n", slot, opts)
	fmt.Fprintf(&b, "3 2 0:11 / %s %s - ext4 /dev/nvme0n1 rw\n", dst, opts)
	if dstHasSubmount {
		fmt.Fprintf(&b, "4 3 0:12 / %s/nested %s - ext4 /dev/nvme0n1 rw\n", dst, opts)
		fmt.Fprintf(&b, "5 4 0:13 / %s/nested/deep %s - ext4 /dev/nvme0n1 rw\n", dst, opts)
	}
	// A sibling whose path shares dst's string prefix must not match.
	fmt.Fprintf(&b, "6 2 0:14 / %s0 %s - tmpfs tmpfs rw\n", dst, opts)
	return b.String()
}

// Audit 76 P2-4: detection includes the bind itself and every submount
// underneath it (deepest first), and never matches prefix-sharing siblings.
func TestStagedRemountTargetsSubmounts(t *testing.T) {
	dst := "/slot/.spawn-node-inputs/0"
	ms, err := parseMountinfo(strings.NewReader(stagedMountinfo("/slot", dst, true, true)))
	if err != nil {
		t.Fatal(err)
	}
	got := stagedRemountTargets(ms, dst)
	want := []string{dst + "/nested/deep", dst + "/nested", dst}
	if len(got) != len(want) {
		t.Fatalf("stagedRemountTargets = %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("stagedRemountTargets = %v, want %v", got, want)
		}
	}
	if mp, writable := stagedMountWritableOn(ms, dst); !writable || mp != dst {
		t.Fatalf("stagedMountWritableOn = %q,%v, want %q,true", mp, writable, dst)
	}
	ro, err := parseMountinfo(strings.NewReader(stagedMountinfo("/slot", dst, true, false)))
	if err != nil {
		t.Fatal(err)
	}
	if mp, writable := stagedMountWritableOn(ro, dst); writable {
		t.Fatalf("read-only mounts reported writable at %q", mp)
	}
}

// Audit 76 P1-3: a remountReadOnly failure (after bindHeld succeeded) records
// the bind for unmounting and leaves the host source directory intact.
func TestPrepareRemountFailureKeepsSourceIntact(t *testing.T) {
	for _, tc := range []struct {
		name        string
		hasSubmount bool
		failAt      func(dst string) string
		wantRemount []string
	}{
		{
			name:        "bind itself fails",
			hasSubmount: false,
			failAt:      func(dst string) string { return dst },
			wantRemount: []string{"dst"},
		},
		{
			name:        "submount fails",
			hasSubmount: true,
			failAt:      func(dst string) string { return dst + "/nested/deep" },
			wantRemount: []string{"dst/nested/deep"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			src := t.TempDir()
			marker := filepath.Join(src, "cas-object")
			if err := os.WriteFile(marker, []byte("precious"), 0o600); err != nil {
				t.Fatal(err)
			}
			slot := t.TempDir()
			plan := &Plan{Slot: slot}
			dst := filepath.Join(slot, ".spawn-node-inputs", "0")
			fixture := stagedMountinfo(slot, dst, tc.hasSubmount, true)
			s := &stagedInputs{
				items: []stagedInput{{target: src, held: heldTarget{fd: -1, dir: true}}},
				bind: func(h heldTarget, dst string) error {
					return os.MkdirAll(dst, 0o755)
				},
				mounts: func() ([]mountEntry, error) {
					return parseMountinfo(strings.NewReader(fixture))
				},
			}
			failTarget := tc.failAt(dst)
			var remounts []string
			s.remount = func(d, statPath string) error {
				remounts = append(remounts, d)
				if len(s.bound) != 1 || s.bound[0] != dst {
					t.Fatalf("remount %s before bind recorded in bound: %v", d, s.bound)
				}
				if d == failTarget {
					return syscall.EPERM
				}
				return nil
			}
			if _, err := s.prepare(plan); err == nil {
				t.Fatal("prepare succeeded despite remount failure")
			}
			var want []string
			for _, w := range tc.wantRemount {
				if w == "dst" {
					w = dst
				} else if strings.HasPrefix(w, "dst/") {
					w = dst + strings.TrimPrefix(w, "dst")
				}
				want = append(want, w)
			}
			if len(remounts) != len(want) {
				t.Fatalf("remount calls = %v, want %v", remounts, want)
			}
			for i := range want {
				if remounts[i] != want[i] {
					t.Fatalf("remount calls = %v, want %v", remounts, want)
				}
			}
			if len(s.bound) != 1 || s.bound[0] != dst {
				t.Fatalf("bound after failed prepare = %v, want [%s]", s.bound, dst)
			}
			var unmounted []string
			s.unmount = func(target string, flags int) error {
				unmounted = append(unmounted, target)
				return nil
			}
			s.release()
			if len(unmounted) != 1 || unmounted[0] != dst {
				t.Fatalf("release unmounted %v, want [%s]", unmounted, dst)
			}
			if _, err := os.Stat(marker); err != nil {
				t.Fatalf("source directory damaged after failed prepare: %v", err)
			}
			if b, err := os.ReadFile(marker); err != nil || string(b) != "precious" {
				t.Fatalf("source marker = %q, %v", b, err)
			}
			if _, err := os.Stat(filepath.Dir(dst)); !os.IsNotExist(err) {
				t.Fatalf("input dir still present after successful unmount release: %v", err)
			}
		})
	}
}

// Audit 76 P2-4: prepare remounts the bind and every writable submount
// read-only deepest first, and fails closed if a mount remains writable.
func TestPrepareRemountsSubmountsReadOnlyAndFailsClosed(t *testing.T) {
	slot := t.TempDir()
	plan := &Plan{Slot: slot}
	dst := filepath.Join(slot, ".spawn-node-inputs", "0")
	src := t.TempDir()
	writable := stagedMountinfo(slot, dst, true, true)
	readonly := stagedMountinfo(slot, dst, true, false)
	mountCalls := 0
	var mounts []string
	remounted := map[string]bool{}
	s := &stagedInputs{
		items: []stagedInput{{target: src, held: heldTarget{fd: -1, dir: true}}},
		bind: func(h heldTarget, dst string) error {
			return os.MkdirAll(dst, 0o755)
		},
		mounts: func() ([]mountEntry, error) {
			mountCalls++
			fixture := writable
			if len(remounted) == 3 {
				fixture = readonly
			}
			return parseMountinfo(strings.NewReader(fixture))
		},
		remount: func(d, statPath string) error {
			mounts = append(mounts, d)
			remounted[d] = true
			return nil
		},
		unmount: func(target string, flags int) error { return nil },
	}
	out, err := s.prepare(plan)
	if err != nil {
		t.Fatalf("prepare: %v", err)
	}
	want := []string{dst + "/nested/deep", dst + "/nested", dst}
	if len(mounts) != len(want) {
		t.Fatalf("remount order = %v, want %v", mounts, want)
	}
	for i := range want {
		if mounts[i] != want[i] {
			t.Fatalf("remount order = %v, want %v", mounts, want)
		}
	}
	if len(out.Untar) != 0 || len(out.Materialize) != 0 {
		t.Fatalf("plan rewrite on empty lists: %+v", out)
	}
	s.release()
	if _, err := os.Stat(filepath.Join(slot, ".spawn-node-inputs")); !os.IsNotExist(err) {
		t.Fatalf("input dir still present after release: %v", err)
	}

	// A remount that reports success while the mount stays writable fails closed.
	slot2 := t.TempDir()
	plan2 := &Plan{Slot: slot2}
	dst2 := filepath.Join(slot2, ".spawn-node-inputs", "0")
	static := stagedMountinfo(slot2, dst2, true, true)
	s2 := &stagedInputs{
		items: []stagedInput{{target: src, held: heldTarget{fd: -1, dir: true}}},
		bind:  func(h heldTarget, dst string) error { return os.MkdirAll(dst, 0o755) },
		mounts: func() ([]mountEntry, error) {
			return parseMountinfo(strings.NewReader(static))
		},
		remount: func(d, statPath string) error { return nil },
		unmount: func(target string, flags int) error { return nil },
	}
	if _, err := s2.prepare(plan2); err == nil || !strings.Contains(err.Error(), "remains writable") {
		t.Fatalf("prepare with still-writable mount = %v, want fail closed", err)
	}
	s2.release()
}

// Audit 76 P1-3: if an unmount fails, release must not RemoveAll the input
// directory (which would traverse a still-mounted bind into the source tree).
func TestReleaseUnmountFailureSkipsRemoveAll(t *testing.T) {
	makeInputs := func(t *testing.T) (dir, marker string) {
		t.Helper()
		root := t.TempDir()
		dir = filepath.Join(root, ".spawn-node-inputs")
		if err := os.MkdirAll(filepath.Join(dir, "0"), 0o700); err != nil {
			t.Fatal(err)
		}
		marker = filepath.Join(dir, "0", "source-object")
		if err := os.WriteFile(marker, []byte("source"), 0o600); err != nil {
			t.Fatal(err)
		}
		return dir, marker
	}

	dir, marker := makeInputs(t)
	var unmounted []string
	s := &stagedInputs{
		dir:   dir,
		bound: []string{filepath.Join(dir, "0")},
		unmount: func(target string, flags int) error {
			unmounted = append(unmounted, target)
			return syscall.EPERM
		},
	}
	if err := s.release(); err == nil {
		t.Fatal("release with failed unmount returned nil error")
	}
	if len(unmounted) != 1 || unmounted[0] != filepath.Join(dir, "0") {
		t.Fatalf("unmount calls = %v, want one MNT_DETACH on %s", unmounted, filepath.Join(dir, "0"))
	}
	if b, err := os.ReadFile(marker); err != nil || string(b) != "source" {
		t.Fatalf("source contents removed after failed unmount: %q, %v", b, err)
	}
	if s.dir != "" || s.bound != nil {
		t.Fatalf("release not idempotent: dir=%q bound=%v", s.dir, s.bound)
	}

	// EINVAL and ENOENT mean the mount is already gone: removal is safe.
	for _, ignored := range []error{syscall.EINVAL, syscall.ENOENT} {
		dir, _ := makeInputs(t)
		s := &stagedInputs{
			dir:   dir,
			bound: []string{filepath.Join(dir, "0")},
			unmount: func(target string, flags int) error {
				return ignored
			},
		}
		if err := s.release(); err != nil {
			t.Fatalf("release with %v returned error: %v", ignored, err)
		}
		if _, err := os.Stat(dir); !os.IsNotExist(err) {
			t.Fatalf("release with %v left input dir: %v", ignored, err)
		}
	}
}
