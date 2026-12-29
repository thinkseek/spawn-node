package front

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

// Audit 119 P2-6: a failed parent-directory sync removes the newly created
// key only when the path still names the file we created.
func TestCreatePrimaryKeyRollbackSameFileAudit119(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "node.pk8")
	old := filepath.Join(dir, "node.pk8-old")
	err := createPrimaryKeyFileWith(path, func(string) error {
		if err := os.Rename(path, old); err != nil {
			return err
		}
		if err := os.WriteFile(path, []byte("replacement"), 0o600); err != nil {
			return err
		}
		return errors.New("sync failed")
	})
	if err == nil || !strings.Contains(err.Error(), "sync failed") {
		t.Fatalf("key creation = %v, want sync failed", err)
	}
	b, rerr := os.ReadFile(path)
	if rerr != nil || string(b) != "replacement" {
		t.Fatalf("rollback touched a swapped key: %q %v", b, rerr)
	}
	if _, lerr := os.Lstat(old); lerr != nil {
		t.Fatalf("original key gone: %v", lerr)
	}
}

// Audit 119 P2-6: a rollback removal error is joined with the sync error,
// never discarded.
func TestCreatePrimaryKeyJoinsRemoveErrorAudit119(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root can remove entries from a read-only directory")
	}
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })
	path := filepath.Join(dir, "node.pk8")
	err := createPrimaryKeyFileWith(path, func(string) error {
		if cerr := os.Chmod(dir, 0o500); cerr != nil {
			return cerr
		}
		return errors.New("sync failed")
	})
	if err == nil || !strings.Contains(err.Error(), "sync failed") ||
		!errors.Is(err, syscall.EACCES) && !errors.Is(err, os.ErrPermission) {
		t.Fatalf("key rollback error = %v, want sync failed joined with permission error", err)
	}
}
