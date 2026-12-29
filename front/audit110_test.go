package front

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Audit 110 P2-6: a failed parent-directory sync removes the newly created
// primary key instead of leaving an un-synced key on disk.
func TestCreatePrimaryKeyFileRollsBackOnSyncFailureAudit110(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "node.pk8")
	if err := createPrimaryKeyFileWith(path, func(string) error { return errors.New("sync failed") }); err == nil || !strings.Contains(err.Error(), "sync failed") {
		t.Fatalf("key creation with failing sync = %v, want sync failed", err)
	}
	if _, err := os.Lstat(path); !os.IsNotExist(err) {
		t.Fatalf("key left on disk after sync failure: %v", err)
	}
	synced := false
	if err := createPrimaryKeyFileWith(path, func(d string) error {
		synced = true
		if d != dir {
			t.Errorf("sync dir = %q, want %q", d, dir)
		}
		return nil
	}); err != nil || !synced {
		t.Fatalf("key creation with good sync: err=%v synced=%v", err, synced)
	}
	if _, err := os.Lstat(path); err != nil {
		t.Fatalf("key missing after successful creation: %v", err)
	}
}
