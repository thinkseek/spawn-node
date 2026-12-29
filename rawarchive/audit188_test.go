package rawarchive

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/thinkseek/spawn-node/proto"
)

func audit188Enqueue(t *testing.T, a *Archiver) {
	t.Helper()
	in := SegmentInput{
		SourceKind: "t3_code", Engine: "claude", ArtifactKind: "native_transcript",
		SessionKey: "sess", LogicalPath: "session.jsonl", CapturedAtMs: uint64(time.Now().UnixMilli()),
	}
	if err := a.EnqueuePlaintext(in, []byte("{\"ok\":true}\n")); err != nil {
		t.Fatal(err)
	}
}

// Audit 188 P2-8: spool metadata reads reject symlinked, oversized, and FIFO
// entries without blocking or following the link, and the spool reaper removes
// stale symlinked .meta.json entries while leaving regular metadata alone.
func TestSpoolMetadataSymlinkFIFOAndSizeGuardsAudit188(t *testing.T) {
	t.Run("symlinked metadata", func(t *testing.T) {
		a, uploads := newAudit175UploadArchiver(t)
		audit188Enqueue(t, a)
		_, metaPath, _ := spoolPaths(t, a)
		meta, err := os.ReadFile(metaPath)
		if err != nil {
			t.Fatal(err)
		}
		canary := filepath.Join(t.TempDir(), "canary.meta.json")
		if err := os.WriteFile(canary, meta, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Remove(metaPath); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(canary, metaPath); err != nil {
			t.Fatal(err)
		}
		a.DrainSpoolOnce(context.Background())
		if n := uploads.Load(); n != 0 {
			t.Fatalf("gateway received %d requests for symlinked metadata", n)
		}
		if ents, err := os.ReadDir(a.spoolDir); err != nil || len(ents) != 0 {
			t.Fatalf("symlinked metadata item not dropped: entries=%v err=%v", ents, err)
		}
		got, err := os.ReadFile(canary)
		if err != nil || !bytes.Equal(got, meta) {
			t.Fatalf("symlink target altered: err=%v len=%d want=%d", err, len(got), len(meta))
		}
	})

	t.Run("oversized metadata", func(t *testing.T) {
		a, uploads := newAudit175UploadArchiver(t)
		audit188Enqueue(t, a)
		_, metaPath, _ := spoolPaths(t, a)
		oversized := bytes.Repeat([]byte("x"), proto.MaxRawSessionMetaBytes+1)
		if err := os.WriteFile(metaPath, oversized, 0o600); err != nil {
			t.Fatal(err)
		}
		a.DrainSpoolOnce(context.Background())
		if n := uploads.Load(); n != 0 {
			t.Fatalf("gateway received %d requests for oversized metadata", n)
		}
		if ents, err := os.ReadDir(a.spoolDir); err != nil || len(ents) != 0 {
			t.Fatalf("oversized metadata item not dropped: entries=%v err=%v", ents, err)
		}
	})

	t.Run("FIFO metadata", func(t *testing.T) {
		a, uploads := newAudit175UploadArchiver(t)
		audit188Enqueue(t, a)
		_, metaPath, _ := spoolPaths(t, a)
		if err := os.Remove(metaPath); err != nil {
			t.Fatal(err)
		}
		if err := syscall.Mkfifo(metaPath, 0o600); err != nil {
			t.Skipf("mkfifo unavailable: %v", err)
		}
		done := make(chan struct{})
		go func() {
			a.DrainSpoolOnce(context.Background())
			close(done)
		}()
		select {
		case <-done:
		case <-time.After(3 * time.Second):
			t.Fatal("DrainSpoolOnce blocked on FIFO metadata")
		}
		if n := uploads.Load(); n != 0 {
			t.Fatalf("gateway received %d requests for FIFO metadata", n)
		}
		if ents, err := os.ReadDir(a.spoolDir); err != nil || len(ents) != 0 {
			t.Fatalf("FIFO metadata item not dropped: entries=%v err=%v", ents, err)
		}
	})

	t.Run("reapSpool removes stale symlinked metadata", func(t *testing.T) {
		a, _ := newAudit175UploadArchiver(t)
		audit188Enqueue(t, a)
		_, metaPath, ctPath := spoolPaths(t, a)
		evil := filepath.Join(a.spoolDir, "evil.meta.json")
		target := filepath.Join(t.TempDir(), "outside.meta.json")
		if err := os.WriteFile(target, []byte("{}"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(target, evil); err != nil {
			t.Fatal(err)
		}
		entries, err := os.ReadDir(a.spoolDir)
		if err != nil {
			t.Fatal(err)
		}
		a.reapSpool(time.Now().Add(2*spoolOrphanGrace), entries)
		if _, err := os.Lstat(evil); !os.IsNotExist(err) {
			t.Fatalf("stale symlinked metadata not reaped: err=%v", err)
		}
		for _, p := range []string{metaPath, ctPath} {
			if _, err := os.Lstat(p); err != nil {
				t.Fatalf("live spool file %s was removed: %v", p, err)
			}
		}
		if _, err := os.Stat(target); err != nil {
			t.Fatalf("reap followed and removed symlink target: %v", err)
		}
	})
}

func audit188CountDirFDs(t *testing.T, dir string) int {
	t.Helper()
	ents, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		return -1
	}
	prefix := dir + string(os.PathSeparator)
	n := 0
	for _, e := range ents {
		target, err := os.Readlink(filepath.Join("/proc/self/fd", e.Name()))
		if err == nil && strings.HasPrefix(target, prefix) {
			n++
		}
	}
	return n
}

// Audit 188 P2-9: opening a regular file whose inode differs from the lstat
// snapshot closes the opened descriptor instead of leaking it.
func TestOpenRegularSameInRootClosesOnMismatchAudit188(t *testing.T) {
	dir := t.TempDir()
	pathA := filepath.Join(dir, "a.txt")
	pathB := filepath.Join(dir, "b.txt")
	if err := os.WriteFile(pathA, []byte("aaa"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(pathB, []byte("bbb"), 0o600); err != nil {
		t.Fatal(err)
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()

	wantB, err := os.Lstat(pathB)
	if err != nil {
		t.Fatal(err)
	}
	before := audit188CountDirFDs(t, dir)
	const attempts = 64
	for i := 0; i < attempts; i++ {
		f, _, ferr := openRegularSameInRoot(root, "a.txt", 1<<20, wantB)
		if f != nil {
			f.Close()
		}
		if !errors.Is(ferr, errNotRegular) {
			t.Fatalf("openRegularSameInRoot mismatch err = %v, want errNotRegular", ferr)
		}
	}
	if before >= 0 {
		after := audit188CountDirFDs(t, dir)
		if after != before {
			t.Fatalf("fd count after %d mismatched opens = %d, want %d (leaked descriptors)", attempts, after, before)
		}
	}

	wantA, err := os.Lstat(pathA)
	if err != nil {
		t.Fatal(err)
	}
	f, _, err := openRegularSameInRoot(root, "a.txt", 1<<20, wantA)
	if err != nil {
		t.Fatalf("openRegularSameInRoot matching inode: %v", err)
	}
	data, rerr := io.ReadAll(f)
	f.Close()
	if rerr != nil || string(data) != "aaa" {
		t.Fatalf("opened file = (%q, %v), want aaa", data, rerr)
	}
}
