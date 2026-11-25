package cas

import (
	"testing"
	"time"
)

// NB5: a pin written while a GC pass runs (between its read of the pins and
// its evictions) must never return with its object present and then lose
// it to that pass. Pin waits for the pass: when it returns, the object is
// either kept or already gone (and the caller fetches it), and every later
// pass keeps it.
func TestPinDuringGCNeverLosesAPresentObject(t *testing.T) {
	s, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	d, err := s.PutBytes(NSArtifacts, []byte("a baseline bundle"))
	if err != nil {
		t.Fatal(err)
	}
	type pinned struct {
		err     error
		present bool // the object was there when Pin returned
	}
	res := make(chan pinned, 1)
	returnedDuringPass := false
	s.afterPinned = func() {
		s.afterPinned = nil
		go func() { // a grant accepted right now pins its inputs
			err := s.Pin("lease", "gate-race.1", []Digest{d})
			res <- pinned{err, s.Has(d)}
		}()
		select {
		case r := <-res:
			returnedDuringPass = true
			res <- r
		case <-time.After(300 * time.Millisecond):
		}
	}
	if _, err := s.GC(map[string]int64{NSArtifacts: 0}); err != nil { // evict every unpinned object
		t.Fatal(err)
	}
	r := <-res
	if r.err != nil {
		t.Fatal(r.err)
	}
	if returnedDuringPass {
		t.Fatal("Pin returned while a GC pass was between reading the pins and evicting")
	}
	if r.present && !s.Has(d) {
		t.Fatal("the object was present when Pin returned, then evicted by the pass")
	}
	// The job finds it missing and fetches it again; from now on it stays.
	if !s.Has(d) {
		if _, err := s.PutBytes(NSArtifacts, []byte("a baseline bundle")); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := s.GC(map[string]int64{NSArtifacts: 0}); err != nil {
		t.Fatal(err)
	}
	if !s.Has(d) {
		t.Fatal("a pinned object was evicted")
	}
}
