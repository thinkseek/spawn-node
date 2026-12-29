package cas_test

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"github.com/thinkseek/spawn-node/cas"
)

// Audit 108 P2-1: PutWithStats verifies an existing object before reporting
// Deduped; a corrupt object is replaced by the verified bytes.
func TestPutWithStatsReplacesCorruptExistingObjectAudit108(t *testing.T) {
	s, err := cas.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	payload := []byte("verified-payload")
	d := cas.SHA256Of(payload)
	p := s.Path(d)
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte("corrupt"), 0o644); err != nil {
		t.Fatal(err)
	}
	res, err := s.PutWithStats(cas.NSArtifacts, bytes.NewReader(payload), d)
	if err != nil {
		t.Fatal(err)
	}
	if res.Deduped {
		t.Fatal("PutWithStats reported a corrupt existing object as Deduped")
	}
	if res.Size != int64(len(payload)) {
		t.Fatalf("result size = %d, want %d", res.Size, len(payload))
	}
	got, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("stored object = %q, want %q", got, payload)
	}
	if err := s.Verify(d); err != nil {
		t.Fatalf("Verify after repair: %v", err)
	}
	// A valid existing object still dedupes.
	res, err = s.PutWithStats(cas.NSArtifacts, bytes.NewReader(payload), d)
	if err != nil || !res.Deduped {
		t.Fatalf("valid object dedupe: %+v %v", res, err)
	}
}
