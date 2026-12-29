package executor

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

// Audit 188 P2-14: dirUsedMB bounds its walk by entry count and depth so a
// hostile gate tree cannot stall the executor slot goroutine.
func TestDirUsedMBBBounded(t *testing.T) {
	root := t.TempDir()
	big := filepath.Join(root, "big.bin")
	f, err := os.OpenFile(big, os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Truncate(1<<20 + 1); err != nil {
		f.Close()
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	// A file below the depth cap is not counted.
	dir := root
	for i := range maxDirUsedDepth + 4 {
		dir = filepath.Join(dir, fmt.Sprintf("d%02d", i))
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	deep := filepath.Join(dir, "deep.bin")
	f, err = os.OpenFile(deep, os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Truncate(8 << 20); err != nil {
		f.Close()
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	if got := dirUsedMB(root); got != 2 {
		t.Fatalf("dirUsedMB with deep file = %d MiB, want 2 (deep file past depth cap)", got)
	}

	// A wide directory stops at the entry cap: all files are sparse 1 MiB.
	wide := t.TempDir()
	for i := range maxDirUsedEntries + 32 {
		p := filepath.Join(wide, fmt.Sprintf("f%05d", i))
		f, err := os.OpenFile(p, os.O_CREATE|os.O_WRONLY, 0o600)
		if err != nil {
			t.Fatal(err)
		}
		if err := f.Truncate(1 << 20); err != nil {
			f.Close()
			t.Fatal(err)
		}
		if err := f.Close(); err != nil {
			t.Fatal(err)
		}
	}
	if got := dirUsedMB(wide); got != maxDirUsedEntries {
		t.Fatalf("dirUsedMB with excess entries = %d MiB, want %d (entry cap)", got, maxDirUsedEntries)
	}
}
