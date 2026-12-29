package sandbox

import (
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestReadHarvestDir(t *testing.T) {
	hex := func(i int) string { return fmt.Sprintf("%040x", i) }
	slot := t.TempDir()
	root := filepath.Join(slot, "h", ".cache", "spawn", "gate-times")
	write := func(rel, body string) {
		t.Helper()
		p := filepath.Join(root, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	link := func(target, rel string) {
		t.Helper()
		if err := os.Symlink(target, filepath.Join(root, filepath.FromSlash(rel))); err != nil {
			t.Fatal(err)
		}
	}
	files := func(n int) []string {
		var ks []string
		for i := range n {
			ks = append(ks, fmt.Sprintf("%s/file%03d", hex(0), i))
		}
		return ks
	}
	clear := func() {
		t.Helper()
		if err := os.RemoveAll(root); err != nil {
			t.Fatal(err)
		}
	}

	// Only <40 lowercase hex> directories, one level down, and their plain files.
	write(hex(0)+"/candidate.a.sh", "1234")
	write("not-a-root/candidate.a.sh", "9")
	write("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA/candidate.a.sh", "9")
	write(hex(1)+"/nested/candidate.a.sh", "9")
	link(hex(0), hex(2))
	link("candidate.a.sh", hex(0)+"/link.sh")
	if got := slices.Sorted(maps.Keys(ReadHarvestDir(root))); !slices.Equal(got, []string{hex(0) + "/candidate.a.sh"}) {
		t.Errorf("harvested %q", got)
	}

	// At most 16 roots, in name order: 0 to 9 and a to f are kept, 10 is not.
	clear()
	for i := range MaxHarvestRoots + 1 {
		write(hex(i)+"/f", "1")
	}
	if got := slices.Sorted(maps.Keys(ReadHarvestDir(root))); len(got) != MaxHarvestRoots || slices.Contains(got, hex(16)+"/f") {
		t.Errorf("%d roots harvested: %q", len(got), got)
	}

	// At most 64 files in all.
	clear()
	for _, rel := range files(MaxHarvestFiles + 1) {
		write(rel, "1")
	}
	if got := slices.Sorted(maps.Keys(ReadHarvestDir(root))); !slices.Equal(got, files(MaxHarvestFiles)) {
		t.Errorf("%d files harvested, want %d", len(got), MaxHarvestFiles)
	}

	// At most 64 KiB in a file, 96 KiB in all.
	clear()
	big := strings.Repeat("x", MaxHarvestFile)
	write(hex(0)+"/a", big)
	write(hex(0)+"/b", big+"x") // over the file cap
	write(hex(0)+"/c", strings.Repeat("x", MaxHarvestBytes))
	if got := slices.Sorted(maps.Keys(ReadHarvestDir(root))); !slices.Equal(got, []string{hex(0) + "/a"}) {
		t.Errorf("harvested %q, want only the 64 KiB file", got)
	}
	write(hex(0)+"/b", strings.Repeat("x", MaxHarvestBytes-MaxHarvestFile)) // 64 KiB + 32 KiB: at the cap
	write(hex(0)+"/c", "x")                                                 // over it
	if got := slices.Sorted(maps.Keys(ReadHarvestDir(root))); !slices.Equal(got, []string{hex(0) + "/a", hex(0) + "/b"}) {
		t.Errorf("harvested %q", got)
	}

	// A symlink on the way to the directory is never followed either.
	clear()
	write(hex(0)+"/f", "1")
	for _, rel := range []string{"h", "h/.cache", "h/.cache/spawn", "h/.cache/spawn/gate-times"} {
		p := filepath.Join(slot, filepath.FromSlash(rel))
		if err := os.Symlink(p, p+".alias"); err != nil {
			t.Fatal(err)
		}
		alias := p + ".alias" + strings.TrimPrefix(root, p)
		if got := ReadHarvestDir(alias); got != nil {
			t.Errorf("harvested through the symlinked %s: %q", rel, slices.Sorted(maps.Keys(got)))
		}
	}
	if got := ReadHarvestDir(filepath.Join(t.TempDir(), "missing")); got != nil {
		t.Errorf("harvested from nothing: %q", got)
	}
}

// Audit 188 P2-12: directory reads are batched and bounded, stopping at the
// entry limit instead of reading an unbounded directory whole.
func TestReadHarvestDirBoundedEntries(t *testing.T) {
	dir := t.TempDir()
	const total = 100
	for i := range total {
		if err := os.WriteFile(filepath.Join(dir, fmt.Sprintf("entry%03d", i)), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	f, err := os.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	ents, err := readSorted(f, 5)
	if err != nil || len(ents) != 5 {
		f.Close()
		t.Fatalf("readSorted(5) = %d entries, %v; want 5", len(ents), err)
	}
	// The rest of the directory was not consumed by the bounded read.
	if rest, err := f.ReadDir(1); len(rest) != 1 || err != nil {
		f.Close()
		t.Fatalf("bounded read consumed the directory: rest=%d err=%v", len(rest), err)
	}
	f.Close()

	// More entries than the cap: ReadHarvestDir stops at MaxHarvestRoots
	// after reading a bounded prefix of the directory.
	root := filepath.Join(t.TempDir(), "harvest")
	for i := range maxHarvestDirEntries + 100 {
		sub := filepath.Join(root, fmt.Sprintf("%040x", i))
		if err := os.MkdirAll(sub, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(sub, "f"), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	got := ReadHarvestDir(root)
	if len(got) != MaxHarvestRoots {
		t.Fatalf("ReadHarvestDir with excess entries: %d files, want %d", len(got), MaxHarvestRoots)
	}
}
