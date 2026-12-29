//go:build unix

package nodesync

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

func TestReadPlainRegularRootDescriptorRelativeAndRejectsSymlinks(t *testing.T) {
	root := t.TempDir()
	realDir := filepath.Join(root, "toolchains", "1.82.0")
	if err := os.MkdirAll(realDir, 0o700); err != nil {
		t.Fatal(err)
	}
	leaf := filepath.Join(realDir, toolchainRustupHomeFile)
	if err := os.WriteFile(leaf, []byte("/rh\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	b, err := readPlainRegularRoot(root, []string{"toolchains", "1.82.0"}, toolchainRustupHomeFile, leaf, 4096)
	if err != nil || string(b) != "/rh\n" {
		t.Fatalf("readPlainRegularRoot valid = %q, %v", b, err)
	}

	if _, err := readPlainRegularRoot(root, []string{"toolchains", "1.82.0"}, toolchainRustupHomeFile, leaf, 2); err == nil || !strings.Contains(err.Error(), "file too large") {
		t.Fatalf("readPlainRegularRoot oversized = %v, want file too large", err)
	}

	absParentLink := filepath.Join(root, "abs-parent")
	if err := os.Symlink(filepath.Join(root, "toolchains"), absParentLink); err != nil {
		t.Fatal(err)
	}
	if _, err := readPlainRegularRoot(root, []string{"abs-parent", "1.82.0"}, toolchainRustupHomeFile, filepath.Join(absParentLink, "1.82.0", toolchainRustupHomeFile), 4096); err == nil || !strings.Contains(err.Error(), "symlink ancestor") {
		t.Fatalf("abs symlink ancestor = %v, want symlink ancestor", err)
	}

	relParentLink := filepath.Join(root, "rel-parent")
	if err := os.Symlink("toolchains", relParentLink); err != nil {
		t.Fatal(err)
	}
	if _, err := readPlainRegularRoot(root, []string{"rel-parent", "1.82.0"}, toolchainRustupHomeFile, filepath.Join(relParentLink, "1.82.0", toolchainRustupHomeFile), 4096); err == nil || !strings.Contains(err.Error(), "symlink ancestor") {
		t.Fatalf("rel symlink ancestor = %v, want symlink ancestor", err)
	}

	regAncestor := filepath.Join(root, "not-a-dir")
	if err := os.WriteFile(regAncestor, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := readPlainRegularRoot(root, []string{"not-a-dir"}, "child", filepath.Join(regAncestor, "child"), 4096); err == nil || !strings.Contains(err.Error(), "non-directory ancestor") {
		t.Fatalf("regular file ancestor = %v, want non-directory ancestor", err)
	}

	absLeafLink := filepath.Join(realDir, "abs-leaf-link")
	if err := os.Symlink(leaf, absLeafLink); err != nil {
		t.Fatal(err)
	}
	if _, err := readPlainRegularRoot(root, []string{"toolchains", "1.82.0"}, "abs-leaf-link", absLeafLink, 4096); err == nil || !strings.Contains(err.Error(), "not a plain regular file") {
		t.Fatalf("abs symlink leaf = %v, want not a plain regular file", err)
	}

	relLeafLink := filepath.Join(realDir, "rel-leaf-link")
	if err := os.Symlink(toolchainRustupHomeFile, relLeafLink); err != nil {
		t.Fatal(err)
	}
	if _, err := readPlainRegularRoot(root, []string{"toolchains", "1.82.0"}, "rel-leaf-link", relLeafLink, 4096); err == nil || !strings.Contains(err.Error(), "not a plain regular file") {
		t.Fatalf("rel symlink leaf = %v, want not a plain regular file", err)
	}

	if _, err := readPlainRegularRoot(root, []string{"toolchains"}, "1.82.0", realDir, 4096); err == nil || !strings.Contains(err.Error(), "not a plain regular file") {
		t.Fatalf("directory leaf = %v, want not a plain regular file", err)
	}
}

func TestReadPlainRegularRejectsNULWithEINVAL(t *testing.T) {
	root := t.TempDir()
	for _, tc := range []struct {
		name string
		fn   func() ([]byte, error)
	}{
		{"readPlainRegular leaf NUL", func() ([]byte, error) {
			return readPlainRegular("/a\x00b", 4096)
		}},
		{"readPlainRegular parent NUL", func() ([]byte, error) {
			return readPlainRegular("/a\x00b/c", 4096)
		}},
		{"readPlainRegularRoot leaf NUL", func() ([]byte, error) {
			return readPlainRegularRoot(root, nil, "a\x00b", filepath.Join(root, "a\x00b"), 4096)
		}},
		{"readPlainRegularRoot parent NUL", func() ([]byte, error) {
			return readPlainRegularRoot(root, []string{"a\x00b"}, "c", filepath.Join(root, "a\x00b", "c"), 4096)
		}},
	} {
		if _, err := tc.fn(); !errors.Is(err, syscall.EINVAL) {
			t.Fatalf("%s: err=%v, want syscall.EINVAL", tc.name, err)
		}
	}
}
