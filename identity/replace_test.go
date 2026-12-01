package identity

import (
	"bytes"
	"crypto/ed25519"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/thinkseek/spawn-node/proto"
)

// liveIdentity is an enrolled state directory: node.key, spec.json and
// primary.pub, returned with their bytes.
func liveIdentity(t *testing.T) (*State, map[string][]byte) {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "state")
	s, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	if _, err := s.LoadOrCreateKey(); err != nil {
		t.Fatal(err)
	}
	if err := WriteFileDurable(filepath.Join(dir, SpecFile), []byte(`{"v":1,"name":"old"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	_, oldPrimary, _ := ed25519.GenerateKey(nil)
	if err := s.PinPrimary(oldPrimary.Public().(ed25519.PublicKey)); err != nil {
		t.Fatal(err)
	}
	return s, readLive(t, dir)
}

func readLive(t *testing.T, dir string) map[string][]byte {
	t.Helper()
	out := map[string][]byte{}
	for _, f := range replacedFiles {
		b, err := os.ReadFile(filepath.Join(dir, f))
		if err != nil {
			t.Fatal(err)
		}
		out[f] = b
	}
	return out
}

func stageNew(t *testing.T, s *State) (*Replacement, ed25519.PublicKey) {
	t.Helper()
	_, priv, _ := ed25519.GenerateKey(nil)
	r := &Replacement{Key: priv, Spec: []byte(`{"v":1,"name":"new"}`), BootID: BootID(7, [8]byte{1}), NextSeq: 1}
	if err := s.StageReplacement(r); err != nil {
		t.Fatal(err)
	}
	_, primary, _ := ed25519.GenerateKey(nil)
	return r, primary.Public().(ed25519.PublicKey)
}

func wantNew(t *testing.T, dir string, r *Replacement, primary ed25519.PublicKey) {
	t.Helper()
	s := &State{Dir: dir}
	k, err := s.LoadKey()
	if err != nil || !k.Equal(r.Key) {
		t.Fatalf("node.key is not the candidate (%v)", err)
	}
	if b, _ := os.ReadFile(filepath.Join(dir, SpecFile)); !bytes.Equal(b, r.Spec) {
		t.Fatalf("spec.json %s", b)
	}
	if p, err := s.PrimaryPub(); err != nil || !p.Equal(primary) {
		t.Fatalf("primary.pub not the new primary (%v)", err)
	}
	for _, f := range replacedFiles {
		if fi, err := os.Stat(filepath.Join(dir, f)); err != nil || fi.Mode().Perm() != 0o600 {
			t.Fatalf("%s: %v %v", f, fi, err)
		}
	}
	if _, err := os.Lstat(filepath.Join(dir, ReplaceDir)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("%s left behind: %v", ReplaceDir, err)
	}
}

// A crash after the commit marker with only node.key renamed leaves a
// mixed identity on disk; the next Open rolls the rest forward before
// anything reads it, and a second Open has nothing left to do.
func TestOpenRollsForwardAPartlyAppliedReplacement(t *testing.T) {
	s, old := liveIdentity(t)
	r, primary := stageNew(t, s)
	renameHook = func(name string) error {
		if name != KeyFile {
			return errors.New("simulated crash")
		}
		return nil
	}
	t.Cleanup(func() { renameHook = nil })
	if err := s.CommitReplacement(primary); err == nil {
		t.Fatal("the simulated crash did not interrupt the commit")
	}
	renameHook = nil
	now := readLive(t, s.Dir)
	if bytes.Equal(now[KeyFile], old[KeyFile]) || !bytes.Equal(now[SpecFile], old[SpecFile]) || !bytes.Equal(now[PrimaryPubFile], old[PrimaryPubFile]) {
		t.Fatal("setup: the crash did not leave exactly node.key replaced")
	}
	if _, err := os.Stat(filepath.Join(s.Dir, ReplaceDir, CommittedFile)); err != nil {
		t.Fatalf("setup: no commit marker: %v", err)
	}
	dir := s.Dir
	s.Close()
	s2, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	wantNew(t, dir, r, primary)
	s2.Close()
	s3, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	s3.Close()
	wantNew(t, dir, r, primary)
}

// A crash before the marker (staged, or primary.pub written into the
// staging) leaves the live identity byte for byte: Open does not roll an
// uncommitted staging forward, and it can be discarded.
func TestUncommittedReplacementLeavesIdentity(t *testing.T) {
	s, old := liveIdentity(t)
	r, primary := stageNew(t, s)
	if err := WriteFileDurable(s.replacePath(PrimaryPubFile), []byte(proto.B64U(primary)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	dir := s.Dir
	s.Close()
	s2, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer s2.Close()
	now := readLive(t, dir)
	for _, f := range replacedFiles {
		if !bytes.Equal(now[f], old[f]) {
			t.Fatalf("%s changed by an uncommitted replacement", f)
		}
	}
	got, err := s2.LoadReplacement()
	if err != nil || got == nil || !got.Key.Equal(r.Key) || got.BootID != r.BootID || got.NextSeq != 1 || !bytes.Equal(got.Spec, r.Spec) {
		t.Fatalf("staging not kept: %+v %v", got, err)
	}
	if err := s2.DiscardReplacement(); err != nil {
		t.Fatal(err)
	}
	if got, err := s2.LoadReplacement(); got != nil || err != nil {
		t.Fatalf("after discard: %+v %v", got, err)
	}
	now = readLive(t, dir)
	for _, f := range replacedFiles {
		if !bytes.Equal(now[f], old[f]) {
			t.Fatalf("%s changed by a discard", f)
		}
	}
}

// A committed replacement is never discarded or re-staged over: it can
// only roll forward.
func TestCommittedReplacementOnlyRollsForward(t *testing.T) {
	s, _ := liveIdentity(t)
	r, primary := stageNew(t, s)
	renameHook = func(string) error { return errors.New("simulated crash") }
	t.Cleanup(func() { renameHook = nil })
	if err := s.CommitReplacement(primary); err == nil {
		t.Fatal("commit did not fail")
	}
	renameHook = nil
	if err := s.DiscardReplacement(); err == nil {
		t.Fatal("a committed replacement was discarded")
	}
	if err := s.StageReplacement(r); err == nil {
		t.Fatal("a committed replacement was staged over")
	}
	dir := s.Dir
	s.Close()
	s2, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	s2.Close()
	wantNew(t, dir, r, primary)
}
