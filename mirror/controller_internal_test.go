package mirror

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/thinkseek/spawn-node/proto"
)

// Audit 108 P1-2: detectWebLock rejects a symlinked lockfile or web dir
// instead of reading through it.
func TestDetectWebLockRejectsSymlinkAudit108(t *testing.T) {
	base := t.TempDir()
	dir := filepath.Join(base, "ctl")
	web := filepath.Join(dir, "web")
	if err := os.MkdirAll(web, 0o755); err != nil {
		t.Fatal(err)
	}
	outside := filepath.Join(base, "outside.json")
	if err := os.WriteFile(outside, []byte(`{"lockfileVersion":3}`), 0o644); err != nil {
		t.Fatal(err)
	}
	lock := filepath.Join(web, "package-lock.json")
	if err := os.Symlink(outside, lock); err != nil {
		t.Fatal(err)
	}
	if _, _, err := detectWebLock(dir); err == nil {
		t.Fatal("detectWebLock accepted a symlinked package-lock.json")
	}
	if err := os.Remove(lock); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(web, "pnpm-lock.yaml")); err != nil {
		t.Fatal(err)
	}
	if _, _, err := detectWebLock(dir); err == nil {
		t.Fatal("detectWebLock accepted a symlinked pnpm-lock.yaml")
	}
	if err := os.Remove(filepath.Join(web, "pnpm-lock.yaml")); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(web); err != nil {
		t.Fatal(err)
	}
	outDir := filepath.Join(base, "outside-web")
	if err := os.MkdirAll(outDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(outDir, "package-lock.json"), []byte(`{"lockfileVersion":3}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outDir, web); err != nil {
		t.Fatal(err)
	}
	if _, _, err := detectWebLock(dir); err == nil {
		t.Fatal("detectWebLock accepted a symlinked web directory")
	}

	plain := filepath.Join(base, "plain")
	if err := os.MkdirAll(filepath.Join(plain, "web"), 0o755); err != nil {
		t.Fatal(err)
	}
	body := `{"lockfileVersion":3}`
	if err := os.WriteFile(filepath.Join(plain, "web", "package-lock.json"), []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	name, sha, err := detectWebLock(plain)
	if err != nil || name != "package-lock.json" || sha != proto.SHA256Hex([]byte(body)) {
		t.Fatalf("plain lockfile: (%q, %q, %v)", name, sha, err)
	}
}

func TestReadWebLockFileCapAudit108(t *testing.T) {
	dir := t.TempDir()
	web := filepath.Join(dir, "web")
	if err := os.MkdirAll(web, 0o755); err != nil {
		t.Fatal(err)
	}
	f, err := os.OpenFile(filepath.Join(web, "package-lock.json"), os.O_CREATE|os.O_WRONLY, 0o644)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Truncate(MaxWebLockBytes + 1); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	if _, _, err := detectWebLock(dir); err == nil || !strings.Contains(err.Error(), "exceeds") {
		t.Fatalf("over-cap lockfile err = %v, want exceeds", err)
	}
}
