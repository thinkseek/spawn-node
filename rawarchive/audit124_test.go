package rawarchive

import (
	"path/filepath"
	"slices"
	"sync"
	"testing"
)

// Audit 124 P2-5: SetScanConfig updates the collector's engine homes and
// Guardian workdir concurrently-safely so daemon reloads scan the new roots.
func TestSetScanConfigUpdatesDiscoverRootsAudit124(t *testing.T) {
	oldHome, newHome := t.TempDir(), t.TempDir()
	guardianOld, guardianNew := t.TempDir(), t.TempDir()
	includeHomes := false
	a, err := NewArchiver(UploaderOptions{
		StateDir:        t.TempDir(),
		Config:          &Config{IncludeUserHomes: &includeHomes},
		EngineHomes:     map[string]string{"claude": oldHome},
		GuardianWorkDir: guardianOld,
		GuardianEngine:  "claude",
	})
	if err != nil {
		t.Fatal(err)
	}
	paths := func() []string {
		var out []string
		for _, r := range a.discoverRoots() {
			out = append(out, r.path)
		}
		return out
	}
	if got := paths(); !slices.Contains(got, filepath.Clean(oldHome)) || !slices.Contains(got, filepath.Clean(guardianOld)) {
		t.Fatalf("boot roots = %v, want %s and %s", got, oldHome, guardianOld)
	}

	a.SetScanConfig(map[string]string{"codex": newHome}, guardianNew, "codex")
	got := paths()
	if slices.Contains(got, filepath.Clean(oldHome)) || slices.Contains(got, filepath.Clean(guardianOld)) {
		t.Fatalf("retired roots still scanned after SetScanConfig: %v", got)
	}
	if !slices.Contains(got, filepath.Clean(newHome)) || !slices.Contains(got, filepath.Clean(guardianNew)) {
		t.Fatalf("reloaded roots not scanned after SetScanConfig: %v", got)
	}
	root := func(p string) (engine string, ok bool) {
		for _, r := range a.discoverRoots() {
			if r.path == filepath.Clean(p) {
				return r.engine, true
			}
		}
		return "", false
	}
	if eng, ok := root(guardianNew); !ok || eng != "codex" {
		t.Fatalf("guardian root engine = (%q, %v), want codex", eng, ok)
	}

	// Concurrent SetScanConfig and discoverRoots must stay race-free.
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(2)
		go func() {
			defer wg.Done()
			for j := 0; j < 50; j++ {
				a.SetScanConfig(map[string]string{"claude": oldHome}, guardianOld, "claude")
			}
		}()
		go func() {
			defer wg.Done()
			for j := 0; j < 50; j++ {
				_ = a.discoverRoots()
			}
		}()
	}
	wg.Wait()
}
