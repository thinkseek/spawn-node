package rawarchive

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

func newTestEnabledArchiver(t *testing.T, extra ...ExtraRoot) *Archiver {
	t.Helper()
	sk, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	cfg := &Config{PublicKey: sk.PublicKey().Encode(), ExtraRoots: extra}
	a, err := NewArchiver(UploaderOptions{
		StateDir:         t.TempDir(),
		CellID:           "c0",
		Config:           cfg,
		SkipDefaultRoots: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if !a.Enabled() {
		t.Fatal("archiver not enabled")
	}
	return a
}

func spoolEntries(t *testing.T, a *Archiver) []string {
	t.Helper()
	ents, err := os.ReadDir(a.spoolDir)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, e := range ents {
		names = append(names, e.Name())
	}
	return names
}

func TestCollectorRejectsSymlinkFIFOAndSymlinkedParent(t *testing.T) {
	root := t.TempDir()
	srcDir := filepath.Join(root, "sessions")
	outside := filepath.Join(root, "outside")
	for _, d := range []string{srcDir, outside} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	canary := filepath.Join(outside, "canary.jsonl")
	if err := os.WriteFile(canary, []byte("{\"secret\":\"CANARY-DO-NOT-ARCHIVE\"}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(canary, filepath.Join(srcDir, "link.jsonl")); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(filepath.Join(srcDir, "fifo.jsonl"), 0o600); err != nil {
		t.Skipf("mkfifo: %v", err)
	}
	if err := os.Symlink(outside, filepath.Join(srcDir, "sneak")); err != nil {
		t.Fatal(err)
	}
	a := newTestEnabledArchiver(t, ExtraRoot{Path: srcDir, SourceKind: "other", Engine: "other"})
	if n := a.ScanOnce(context.Background()); n != 0 {
		t.Fatalf("ScanOnce enqueued %d symlink/FIFO artifacts", n)
	}
	if got := spoolEntries(t, a); len(got) != 0 {
		t.Fatalf("spool has %v", got)
	}
	rh, err := os.OpenRoot(srcDir)
	if err != nil {
		t.Fatal(err)
	}
	defer rh.Close()
	scan := scanRoot{path: srcDir, sourceKind: "other", engine: "other", artifactKind: "native_transcript", logicalBase: "test", match: isJSONL}
	for _, tc := range []struct{ name, rel string }{
		{"link.jsonl", "link.jsonl"},
		{"fifo.jsonl", "fifo.jsonl"},
		{"sneak/canary.jsonl", "sneak/canary.jsonl"},
	} {
		if n, ch := a.syncFile(rh, scan, filepath.Join(srcDir, tc.name), tc.rel, 4, nil); n != 0 || ch {
			t.Errorf("syncFile(%s) = %d,%v want 0,false", tc.name, n, ch)
		}
	}
	if got := spoolEntries(t, a); len(got) != 0 {
		t.Fatalf("syncFile spooled artifacts: %v", got)
	}
}

func TestEnqueueFileRejectsSymlinkFIFOAndSymlinkedParent(t *testing.T) {
	root := t.TempDir()
	outside := filepath.Join(root, "outside")
	if err := os.MkdirAll(outside, 0o700); err != nil {
		t.Fatal(err)
	}
	canary := filepath.Join(outside, "canary.jsonl")
	if err := os.WriteFile(canary, []byte("CANARY-DO-NOT-ARCHIVE\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(root, "link.jsonl")
	if err := os.Symlink(canary, link); err != nil {
		t.Fatal(err)
	}
	fifo := filepath.Join(root, "fifo.jsonl")
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Skipf("mkfifo: %v", err)
	}
	dirLink := filepath.Join(root, "dirlink")
	if err := os.Symlink(outside, dirLink); err != nil {
		t.Fatal(err)
	}
	a := newTestEnabledArchiver(t)
	for _, p := range []string{link, fifo, filepath.Join(dirLink, "canary.jsonl")} {
		in := SegmentInput{SourceKind: "other", Engine: "other", ArtifactKind: "native_transcript", SessionKey: "k", LogicalPath: "l"}
		if err := a.EnqueueFile(in, p); err != nil {
			t.Errorf("EnqueueFile(%s): %v", p, err)
		}
	}
	if got := spoolEntries(t, a); len(got) != 0 {
		t.Fatalf("EnqueueFile spooled %v", got)
	}
	if _, _, err := openRegularAt(fifo, 0); err == nil {
		t.Fatal("openRegularAt accepted a FIFO")
	}
	if _, _, err := openRegularAt(link, 0); err == nil || strings.Contains(err.Error(), "CANARY") {
		t.Fatalf("openRegularAt accepted a symlink: %v", err)
	}
}
