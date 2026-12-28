package cas_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/thinkseek/spawn-node/cas"
)

func TestDigestStrictSHA256VectorsAndRejections(t *testing.T) {
	empty := cas.SHA256Of(nil)
	const wantEmpty = "sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
	if empty.String() != wantEmpty {
		t.Fatalf("empty sha256 = %s, want %s", empty, wantEmpty)
	}
	abc := cas.SHA256Of([]byte("abc"))
	const wantABC = "sha256:ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
	if abc.String() != wantABC {
		t.Fatalf("abc sha256 = %s, want %s", abc, wantABC)
	}
	for _, valid := range []string{wantEmpty, wantABC, "blake3:" + strings.Repeat("0f", 32)} {
		got, err := cas.ParseDigest(valid)
		if err != nil || got.String() != valid {
			t.Fatalf("ParseDigest(%q) = %v, %v", valid, got, err)
		}
	}
	for _, invalid := range []string{
		"",
		wantEmpty + " ",
		" " + wantEmpty,
		"SHA256:" + empty.Hex,
		"sha256:" + strings.ToUpper(empty.Hex),
		"sha256:" + empty.Hex[:63],
		"sha256:" + empty.Hex + "a",
		empty.Hex,
		"sha512:" + empty.Hex,
		"sha256:" + strings.Repeat("g", 64),
	} {
		if _, err := cas.ParseDigest(invalid); err == nil {
			t.Errorf("ParseDigest(%q) unexpectedly succeeded", invalid)
		}
	}
	if _, err := cas.MustDigest("blake3:" + empty.Hex).NewHash(); !errors.Is(err, cas.ErrAlgoUnavailable) {
		t.Fatalf("blake3 NewHash err = %v, want ErrAlgoUnavailable", err)
	}
}

func TestStoreONoFollowPreventsPathEscapeAndFIFOHang(t *testing.T) {
	t.Run("symlink_root_and_layout", func(t *testing.T) {
		realRoot := t.TempDir()
		symRoot := filepath.Join(t.TempDir(), "sym-cas")
		if err := os.Symlink(realRoot, symRoot); err != nil {
			t.Fatal(err)
		}
		if _, err := cas.Open(symRoot); !errors.Is(err, cas.ErrNotPlain) {
			t.Fatalf("Open(symlink root) = %v, want ErrNotPlain", err)
		}

		root := t.TempDir()
		outside := t.TempDir()
		if err := os.Symlink(outside, filepath.Join(root, "objects")); err != nil {
			t.Fatal(err)
		}
		if _, err := cas.Open(root); !errors.Is(err, cas.ErrNotPlain) {
			t.Fatalf("Open(symlink objects) = %v, want ErrNotPlain", err)
		}
	})

	t.Run("symlink_shard_and_object", func(t *testing.T) {
		s, err := cas.Open(t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		d := cas.SHA256Of([]byte("victim"))
		outside := t.TempDir()
		victim := filepath.Join(outside, "secret")
		if err := os.WriteFile(victim, []byte("victim"), 0o444); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(filepath.Join(s.Root, "objects", d.Algo), 0o700); err != nil {
			t.Fatal(err)
		}
		shardDir := filepath.Join(s.Root, "objects", d.Algo, d.Hex[:2])
		if err := os.Symlink(outside, shardDir); err != nil {
			t.Fatal(err)
		}
		if s.Has(d) {
			t.Fatal("Has reported true across symlink shard dir")
		}
		if err := s.Verify(d); !errors.Is(err, cas.ErrNotPlain) {
			t.Fatalf("Verify across symlink shard = %v, want ErrNotPlain", err)
		}
		if _, err := s.PutBytes(cas.NSArtifacts, []byte("victim")); !errors.Is(err, cas.ErrNotPlain) {
			t.Fatalf("PutBytes across symlink shard = %v, want ErrNotPlain", err)
		}

		// Replace symlink shard with plain dir, then symlink the leaf object itself.
		if err := os.Remove(shardDir); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(shardDir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(victim, s.Path(d)); err != nil {
			t.Fatal(err)
		}
		if s.Has(d) {
			t.Fatal("Has reported true for symlinked object file")
		}
		if _, err := s.OpenObject(d); !errors.Is(err, cas.ErrNotPlain) {
			t.Fatalf("OpenObject(symlink) = %v, want ErrNotPlain", err)
		}
		if err := s.Verify(d); !errors.Is(err, cas.ErrNotPlain) {
			t.Fatalf("Verify(symlink) = %v, want ErrNotPlain", err)
		}
	})

	t.Run("tmp_path_escape_and_symlink_access", func(t *testing.T) {
		s, err := cas.Open(t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		d := cas.SHA256Of([]byte("escape"))
		outsideFile := filepath.Join(t.TempDir(), "outside.part")
		if err := os.WriteFile(outsideFile, []byte("escape"), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := s.CommitWithStats(cas.NSArtifacts, outsideFile, d); !errors.Is(err, cas.ErrPathEscape) {
			t.Fatalf("Commit outside tmp = %v, want ErrPathEscape", err)
		}
		relEscape := filepath.Join(s.Root, "tmp", "..", "outside.part")
		if _, err := s.CommitWithStats(cas.NSArtifacts, relEscape, d); !errors.Is(err, cas.ErrPathEscape) {
			t.Fatalf("Commit relative traversal = %v, want ErrPathEscape", err)
		}

		// Symlinked tmp file inside tmp/ is refused by O_NOFOLLOW.
		symTmp := filepath.Join(s.Root, "tmp", "sym.part")
		if err := os.Symlink(outsideFile, symTmp); err != nil {
			t.Fatal(err)
		}
		if _, err := s.CommitWithStats(cas.NSArtifacts, symTmp, d); !errors.Is(err, cas.ErrNotPlain) {
			t.Fatalf("Commit symlinked tmp file = %v, want ErrNotPlain", err)
		}

		// Symlinked access record is refused by O_NOFOLLOW.
		accDir := filepath.Join(s.Root, "access", cas.NSArtifacts, d.Algo)
		if err := os.MkdirAll(accDir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(outsideFile, filepath.Join(accDir, d.Hex)); err != nil {
			t.Fatal(err)
		}
		if err := s.Touch(cas.NSArtifacts, d); !errors.Is(err, cas.ErrNotPlain) {
			t.Fatalf("Touch symlinked access record = %v, want ErrNotPlain", err)
		}
	})

	t.Run("fifo_object_never_blocks", func(t *testing.T) {
		s, err := cas.Open(t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		d := cas.SHA256Of([]byte("fifo"))
		p := s.Path(d)
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := syscall.Mkfifo(p, 0o600); err != nil {
			t.Fatal(err)
		}
		done := make(chan error, 1)
		go func() {
			done <- s.Verify(d)
		}()
		select {
		case err := <-done:
			if !errors.Is(err, cas.ErrNotPlain) {
				t.Fatalf("Verify(FIFO) = %v, want ErrNotPlain", err)
			}
		case <-time.After(time.Second):
			t.Fatal("Verify(FIFO) blocked instead of failing fast")
		}
	})

	t.Run("fifo_touch_never_blocks", func(t *testing.T) {
		s, err := cas.Open(t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		d := cas.SHA256Of([]byte("fifo-touch"))
		accDir := filepath.Join(s.Root, "access", cas.NSArtifacts, d.Algo)
		if err := os.MkdirAll(accDir, 0o700); err != nil {
			t.Fatal(err)
		}
		accPath := filepath.Join(accDir, d.Hex)
		if err := syscall.Mkfifo(accPath, 0o600); err != nil {
			t.Fatal(err)
		}
		done := make(chan error, 1)
		go func() {
			done <- s.Touch(cas.NSArtifacts, d)
		}()
		select {
		case err := <-done:
			if !errors.Is(err, cas.ErrNotPlain) {
				t.Fatalf("Touch(FIFO) = %v, want ErrNotPlain", err)
			}
		case <-time.After(time.Second):
			t.Fatal("Touch(FIFO) blocked instead of failing fast")
		}
	})

	t.Run("commit_refuses_fifo_and_symlink_destination", func(t *testing.T) {
		for _, kind := range []string{"fifo", "symlink"} {
			t.Run(kind, func(t *testing.T) {
				s, err := cas.Open(t.TempDir())
				if err != nil {
					t.Fatal(err)
				}
				payload := []byte("payload-" + kind)
				d := cas.SHA256Of(payload)
				dst := s.Path(d)
				if err := os.MkdirAll(filepath.Dir(dst), 0o700); err != nil {
					t.Fatal(err)
				}
				if kind == "fifo" {
					if err := syscall.Mkfifo(dst, 0o600); err != nil {
						t.Fatal(err)
					}
				} else {
					outside := filepath.Join(t.TempDir(), "outside.bin")
					if err := os.WriteFile(outside, []byte("outside"), 0o600); err != nil {
						t.Fatal(err)
					}
					if err := os.Symlink(outside, dst); err != nil {
						t.Fatal(err)
					}
				}
				tf, err := s.TempFile("commit-*")
				if err != nil {
					t.Fatal(err)
				}
				if _, err := tf.Write(payload); err != nil {
					t.Fatal(err)
				}
				if err := tf.Close(); err != nil {
					t.Fatal(err)
				}
				done := make(chan error, 1)
				go func() {
					_, cerr := s.CommitWithStats(cas.NSArtifacts, tf.Name(), d)
					done <- cerr
				}()
				select {
				case err := <-done:
					if !errors.Is(err, cas.ErrNotPlain) {
						t.Fatalf("Commit(%s dst) = %v, want ErrNotPlain", kind, err)
					}
				case <-time.After(time.Second):
					t.Fatalf("Commit(%s dst) blocked instead of failing fast", kind)
				}
			})
		}
	})
}

func TestStoreRustSpawnCASByteParity(t *testing.T) {
	s, err := cas.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	marker, err := os.ReadFile(filepath.Join(s.Root, cas.Marker))
	if err != nil || string(marker) != "spawn-cas v1\n" {
		t.Fatalf("marker = %q (%v), want %q", marker, err, "spawn-cas v1\n")
	}
	for _, dir := range []string{"objects", "chunk-index", "pins", "access", "tmp"} {
		fi, err := os.Lstat(filepath.Join(s.Root, dir))
		if err != nil || !fi.IsDir() || fi.Mode()&os.ModeSymlink != 0 {
			t.Fatalf("layout dir %s invalid: %v %v", dir, fi, err)
		}
	}

	rawManifest, err := os.ReadFile(filepath.Join("..", "testdata", "d6-cas-v1", "manifest.json"))
	if err != nil {
		t.Fatal(err)
	}
	var mf struct {
		ChunksBinSHA256    string `json:"chunks_bin_sha256"`
		ChildTreeBinSHA256 string `json:"child_tree_bin_sha256"`
		TreeBinSHA256      string `json:"tree_bin_sha256"`
		SnapshotBinSHA256  string `json:"snapshot_bin_sha256"`
		PointerBinSHA256   string `json:"pointer_bin_sha256"`
	}
	if err := json.Unmarshal(rawManifest, &mf); err != nil {
		t.Fatal(err)
	}
	pairs := []struct {
		file string
		want string
	}{
		{"chunks.bin", mf.ChunksBinSHA256},
		{"child_tree.bin", mf.ChildTreeBinSHA256},
		{"tree.bin", mf.TreeBinSHA256},
		{"snapshot.bin", mf.SnapshotBinSHA256},
		{"pointer-100mib.bin", mf.PointerBinSHA256},
	}
	for _, tc := range pairs {
		b, err := os.ReadFile(filepath.Join("..", "testdata", "d6-cas-v1", tc.file))
		if err != nil {
			t.Fatal(err)
		}
		res, err := s.PutBytesWithStats(cas.NSArtifacts, b)
		if err != nil {
			t.Fatalf("PutBytesWithStats(%s): %v", tc.file, err)
		}
		if res.Digest.String() != tc.want {
			t.Fatalf("%s digest = %s, want Rust digest %s", tc.file, res.Digest, tc.want)
		}
		if res.Deduped || res.Size != int64(len(b)) {
			t.Fatalf("%s first put unexpected result: %+v", tc.file, res)
		}
		wantPath := filepath.Join(s.Root, "objects", "sha256", res.Digest.Hex[:2], res.Digest.Hex)
		if res.Path != wantPath {
			t.Fatalf("%s path = %s, want %s", tc.file, res.Path, wantPath)
		}
		fi, err := os.Stat(res.Path)
		if err != nil || fi.Mode().Perm() != 0o444 {
			t.Fatalf("%s mode = %v (%v), want 0444", tc.file, fi.Mode().Perm(), err)
		}

		// Re-inserting identical bytes must hit deduplication and match Verify.
		dup, err := s.PutBytesWithStats(cas.NSArtifacts, b)
		if err != nil {
			t.Fatalf("dup PutBytesWithStats(%s): %v", tc.file, err)
		}
		if !dup.Deduped || dup.Digest != res.Digest || dup.Size != int64(len(b)) {
			t.Fatalf("%s second put should dedup: %+v", tc.file, dup)
		}
		if err := s.Verify(res.Digest); err != nil {
			t.Fatalf("Verify(%s): %v", tc.file, err)
		}
	}
}

func TestStoreConcurrentPutDedupAndVerifyRace(t *testing.T) {
	s, err := cas.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	const payloadCount = 8
	payloads := make([][]byte, payloadCount)
	for i := range payloads {
		payloads[i] = bytes.Repeat([]byte(fmt.Sprintf("cas-concurrent-%02d-", i)), 1024)
	}
	// Pre-populate half so callers observe immediate dedup alongside concurrent writes.
	for i := 0; i < payloadCount/2; i++ {
		if _, err := s.PutBytes(cas.NSArtifacts, payloads[i]); err != nil {
			t.Fatal(err)
		}
	}

	var dedups atomic.Int64
	var writes atomic.Int64
	var wg sync.WaitGroup
	for g := 0; g < 16; g++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for step := 0; step < 32; step++ {
				p := payloads[(id+step)%payloadCount]
				res, err := s.PutBytesWithStats(cas.NSArtifacts, p)
				if err != nil {
					t.Errorf("worker %d PutBytesWithStats: %v", id, err)
					return
				}
				if res.Deduped {
					dedups.Add(1)
				} else {
					writes.Add(1)
				}
				if err := s.Verify(res.Digest); err != nil {
					t.Errorf("worker %d Verify(%s): %v", id, res.Digest, err)
					return
				}
			}
		}(g)
	}
	wg.Wait()
	if dedups.Load() == 0 {
		t.Fatalf("expected concurrent dedup hits, got dedups=%d writes=%d", dedups.Load(), writes.Load())
	}
}

func BenchmarkParseDigest(b *testing.B) {
	sample := "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	b.ReportAllocs()
	for b.Loop() {
		d, err := cas.ParseDigest(sample)
		if err != nil || d.Algo != cas.SHA256 {
			b.Fatal(err)
		}
	}
}

func BenchmarkSHA256Of(b *testing.B) {
	for _, size := range []int{4 << 10, 64 << 10, 1 << 20} {
		payload := bytes.Repeat([]byte("a"), size)
		b.Run(fmt.Sprintf("%dKiB", size>>10), func(b *testing.B) {
			b.SetBytes(int64(size))
			b.ReportAllocs()
			for b.Loop() {
				_ = cas.SHA256Of(payload)
			}
		})
	}
}

func BenchmarkStorePutUnique(b *testing.B) {
	for _, size := range []int{4 << 10, 64 << 10, 1 << 20} {
		b.Run(fmt.Sprintf("%dKiB", size>>10), func(b *testing.B) {
			s, err := cas.Open(b.TempDir())
			if err != nil {
				b.Fatal(err)
			}
			payload := bytes.Repeat([]byte("u"), size)
			b.SetBytes(int64(size))
			b.ReportAllocs()
			b.ResetTimer()
			var i int
			for b.Loop() {
				// Vary the first 8 bytes deterministically so every iteration writes a distinct object.
				for k := 0; k < 8; k++ {
					payload[k] = byte(i >> (8 * k))
				}
				i++
				if _, err := s.PutBytesWithStats(cas.NSArtifacts, payload); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

func BenchmarkStorePutDedupHit(b *testing.B) {
	for _, size := range []int{4 << 10, 64 << 10, 1 << 20} {
		b.Run(fmt.Sprintf("%dKiB", size>>10), func(b *testing.B) {
			s, err := cas.Open(b.TempDir())
			if err != nil {
				b.Fatal(err)
			}
			payload := bytes.Repeat([]byte("h"), size)
			if _, err := s.PutBytesWithStats(cas.NSArtifacts, payload); err != nil {
				b.Fatal(err)
			}
			var dedupHits int64
			b.SetBytes(int64(size))
			b.ReportAllocs()
			b.ResetTimer()
			for b.Loop() {
				res, err := s.PutBytesWithStats(cas.NSArtifacts, payload)
				if err != nil {
					b.Fatal(err)
				}
				if res.Deduped {
					dedupHits++
				}
			}
			b.StopTimer()
			if b.N > 0 {
				b.ReportMetric(100.0*float64(dedupHits)/float64(b.N), "dedup_%")
			}
		})
	}
}

func BenchmarkStoreVerifyNoFollow(b *testing.B) {
	for _, size := range []int{64 << 10, 1 << 20} {
		b.Run(fmt.Sprintf("%dKiB", size>>10), func(b *testing.B) {
			s, err := cas.Open(b.TempDir())
			if err != nil {
				b.Fatal(err)
			}
			payload := bytes.Repeat([]byte("v"), size)
			d, err := s.PutBytes(cas.NSArtifacts, payload)
			if err != nil {
				b.Fatal(err)
			}
			b.SetBytes(int64(size))
			b.ReportAllocs()
			b.ResetTimer()
			for b.Loop() {
				if err := s.Verify(d); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

func BenchmarkStoreConcurrentDedup(b *testing.B) {
	s, err := cas.Open(b.TempDir())
	if err != nil {
		b.Fatal(err)
	}
	const hotSet = 16
	const size = 64 << 10
	hot := make([][]byte, hotSet)
	for i := range hot {
		buf := bytes.Repeat([]byte("c"), size)
		buf[0] = byte(i)
		buf[1] = 0x7f
		hot[i] = buf
		if _, err := s.PutBytes(cas.NSArtifacts, buf); err != nil {
			b.Fatal(err)
		}
	}
	var seq atomic.Uint64
	var hits atomic.Int64
	var total atomic.Int64
	b.SetBytes(size)
	b.ReportAllocs()
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		unique := bytes.Repeat([]byte("q"), size)
		for pb.Next() {
			idx := seq.Add(1)
			var buf []byte
			if idx%5 == 0 {
				for k := 0; k < 8; k++ {
					unique[k] = byte(idx >> (8 * k))
				}
				buf = unique
			} else {
				buf = hot[idx%hotSet]
			}
			res, err := s.PutBytesWithStats(cas.NSArtifacts, buf)
			if err != nil {
				b.Error(err)
				return
			}
			total.Add(1)
			if res.Deduped {
				hits.Add(1)
			}
		}
	})
	b.StopTimer()
	if tot := total.Load(); tot > 0 {
		b.ReportMetric(100.0*float64(hits.Load())/float64(tot), "dedup_%")
	}
}
