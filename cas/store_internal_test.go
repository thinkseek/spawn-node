package cas

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestIsValidName(t *testing.T) {
	valid := []string{
		"a",
		"artifacts",
		"base-cache",
		"gate_01.2:test-ok",
		strings.Repeat("x", 128),
	}
	for _, s := range valid {
		if !isValidName(s) {
			t.Errorf("isValidName(%q) = false, want true", s)
		}
	}
	invalid := []string{
		"",
		".hidden",
		"-dash",
		":colon",
		"bad/slash",
		"bad\\slash",
		"bad space",
		strings.Repeat("x", 129),
	}
	for _, s := range invalid {
		if isValidName(s) {
			t.Errorf("isValidName(%q) = true, want false", s)
		}
	}
}

func TestVerifyReaderSuccessAndMismatch(t *testing.T) {
	payload := bytes.Repeat([]byte("cas-verify-"), 8192)
	want := SHA256Of(payload)
	n, err := verifyReader(bytes.NewReader(payload), want)
	if err != nil {
		t.Fatalf("verifyReader(valid) err = %v", err)
	}
	if n != int64(len(payload)) {
		t.Fatalf("verifyReader(valid) n = %d, want %d", n, len(payload))
	}

	corrupt := append([]byte(nil), payload...)
	corrupt[len(corrupt)-1] ^= 0xff
	gotDigest := SHA256Of(corrupt)
	_, err = verifyReader(bytes.NewReader(corrupt), want)
	var me *MismatchError
	if !errors.As(err, &me) {
		t.Fatalf("verifyReader(corrupt) err = %v, want *MismatchError", err)
	}
	if me.Want != want || me.Got != gotDigest.Hex {
		t.Fatalf("MismatchError = %+v, want Want=%s Got=%s", me, want, gotDigest.Hex)
	}
}

func TestVerifyNoSymlinkUnderRootPaths(t *testing.T) {
	root := t.TempDir()
	outside := t.TempDir()
	objDir := filepath.Join(root, "objects", "sha256", "ab")
	if err := os.MkdirAll(objDir, 0o700); err != nil {
		t.Fatal(err)
	}
	leaf := filepath.Join(objDir, strings.Repeat("ab", 32))
	if err := os.WriteFile(leaf, []byte("ok"), 0o600); err != nil {
		t.Fatal(err)
	}

	// Clean absolute paths (fast path): root itself, existing leaf, non-existent leaf.
	if err := verifyNoSymlinkUnderRoot(root, root); err != nil {
		t.Fatalf("root==target: %v", err)
	}
	if err := verifyNoSymlinkUnderRoot(root, leaf); err != nil {
		t.Fatalf("clean leaf: %v", err)
	}
	if err := verifyNoSymlinkUnderRoot(root, filepath.Join(objDir, strings.Repeat("cd", 32))); err != nil {
		t.Fatalf("clean missing leaf: %v", err)
	}

	// Dirty/relative paths (slow path) still work inside root and reject escapes.
	dirtyTarget := root + "/objects/./sha256//ab/" + strings.Repeat("ab", 32)
	if err := verifyNoSymlinkUnderRoot(root, dirtyTarget); err != nil {
		t.Fatalf("dirty target inside root: %v", err)
	}
	if err := verifyNoSymlinkUnderRoot(root, filepath.Join(root, "objects", "..", "..", "outside")); !errors.Is(err, ErrPathEscape) {
		t.Fatalf("escape target err = %v, want ErrPathEscape", err)
	}
	if err := verifyNoSymlinkUnderRoot(root, filepath.Join(outside, "file")); !errors.Is(err, ErrPathEscape) {
		t.Fatalf("outside target err = %v, want ErrPathEscape", err)
	}

	// Relative root/target.
	wd, err := os.Getwd()
	if err == nil {
		relRoot, rerr := filepath.Rel(wd, root)
		if rerr == nil && !filepath.IsAbs(relRoot) {
			if err := verifyNoSymlinkUnderRoot(relRoot, filepath.Join(relRoot, "objects", "sha256", "ab")); err != nil {
				t.Fatalf("relative inside root: %v", err)
			}
		}
	}

	// Symlink at leaf and intermediate directory both fail with ErrNotPlain.
	symLeaf := filepath.Join(objDir, strings.Repeat("ef", 32))
	if err := os.Symlink(filepath.Join(outside, "x"), symLeaf); err != nil {
		t.Fatal(err)
	}
	if err := verifyNoSymlinkUnderRoot(root, symLeaf); !errors.Is(err, ErrNotPlain) {
		t.Fatalf("symlink leaf err = %v, want ErrNotPlain", err)
	}
	symSub := filepath.Join(root, "objects", "sha256", "cd")
	if err := os.Symlink(outside, symSub); err != nil {
		t.Fatal(err)
	}
	if err := verifyNoSymlinkUnderRoot(root, filepath.Join(symSub, strings.Repeat("11", 32))); !errors.Is(err, ErrNotPlain) {
		t.Fatalf("symlink intermediate err = %v, want ErrNotPlain", err)
	}
}
