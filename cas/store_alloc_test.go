//go:build !race

package cas

import (
	"bytes"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type plainReader struct {
	r io.Reader
}

func (p plainReader) Read(b []byte) (int, error) {
	return p.r.Read(b)
}

func TestVerifyReaderAllocsPooled(t *testing.T) {
	payload := bytes.Repeat([]byte("pool-check-"), 6000) // ~66 KiB > 64 KiB buffer
	d := SHA256Of(payload)
	br := bytes.NewReader(payload)

	// Prime the pool once before measuring allocations.
	if _, err := verifyReader(plainReader{r: br}, d); err != nil {
		t.Fatalf("warmup verifyReader: %v", err)
	}

	allocs := testing.AllocsPerRun(20, func() {
		br.Reset(payload)
		if _, err := verifyReader(plainReader{r: br}, d); err != nil {
			t.Fatalf("verifyReader: %v", err)
		}
	})
	// Only the sha256.New() digest struct (and plainReader interface box) may allocate;
	// the 64 KiB copy buffer and hex digest comparison must not allocate on the heap.
	if allocs > 4 {
		t.Fatalf("verifyReader allocs/run = %.1f, want <= 4 (64 KiB buffer or hex string leaked to heap)", allocs)
	}
}

func TestVerifyNoSymlinkUnderRootCleanPathAllocs(t *testing.T) {
	root := t.TempDir()
	shard := filepath.Join(root, "objects", "sha256", "ab")
	if err := os.MkdirAll(shard, 0o700); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(shard, strings.Repeat("ab", 32))
	if err := os.WriteFile(target, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := verifyNoSymlinkUnderRoot(root, target); err != nil {
		t.Fatal(err)
	}
	allocs := testing.AllocsPerRun(20, func() {
		if err := verifyNoSymlinkUnderRoot(root, target); err != nil {
			t.Fatalf("verifyNoSymlinkUnderRoot: %v", err)
		}
	})
	// 5 os.Lstat calls (root + 4 relative segments) at 2 allocs each in Go stdlib;
	// zero filepath.Abs/filepath.Rel/strings.Split/filepath.Join allocations.
	if allocs > 10 {
		t.Fatalf("verifyNoSymlinkUnderRoot allocs/run = %.1f, want <= 10", allocs)
	}
}
