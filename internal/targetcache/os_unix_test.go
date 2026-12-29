//go:build unix

package targetcache

import (
	"os"
	"path/filepath"
	"testing"
)

func TestWalkStageDirRootDescriptorRelativeAndRejectsSymlinks(t *testing.T) {
	root := t.TempDir()
	realDir := filepath.Join(root, "stage", "sub")
	fatal(t, os.MkdirAll(realDir, 0o700))
	regFile := filepath.Join(root, "regular")
	fatal(t, os.WriteFile(regFile, []byte("x"), 0o600))
	absLink := filepath.Join(root, "abs-link")
	fatal(t, os.Symlink(realDir, absLink))
	relLink := filepath.Join(root, "rel-link")
	fatal(t, os.Symlink("stage/sub", relLink))

	if err := walkStageDirRoot(root, []string{"stage", "sub"}, realDir); err != nil {
		t.Fatalf("walkStageDirRoot real dir failed: %v", err)
	}
	for _, tc := range []struct {
		name  string
		comps []string
	}{
		{"abs symlink", []string{"abs-link"}},
		{"rel symlink", []string{"rel-link"}},
		{"regular file", []string{"regular"}},
	} {
		if err := walkStageDirRoot(root, tc.comps, filepath.Join(root, tc.comps[0])); err == nil {
			t.Fatalf("walkStageDirRoot accepted %s", tc.name)
		}
	}
}
