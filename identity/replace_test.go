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

// A crash inside WriteFileDurable leaves its temporary file (for example
// .COMMITTED.tmp<digits> before a retry wrote COMMITTED, or a staged
// key's): Open removes such leftovers and still rolls forward.
func TestOpenRollsForwardPastLeftoverTempFiles(t *testing.T) {
	s, _ := liveIdentity(t)
	r, primary := stageNew(t, s)
	renameHook = func(string) error { return errors.New("simulated crash") }
	t.Cleanup(func() { renameHook = nil })
	if err := s.CommitReplacement(primary); err == nil {
		t.Fatal("commit did not fail")
	}
	renameHook = nil
	for _, leftover := range []string{".COMMITTED.tmp123456789", ".node.key.tmp42", ".replace.json.tmp7"} {
		if err := os.WriteFile(filepath.Join(s.Dir, ReplaceDir, leftover), []byte("partial"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	dir := s.Dir
	s.Close()
	s2, err := Open(dir)
	if err != nil {
		t.Fatalf("Open with leftover temp files: %v", err)
	}
	s2.Close()
	wantNew(t, dir, r, primary)
}

// Staging over an interrupted staging also clears its temporary files.
func TestStageClearsLeftoverTempFiles(t *testing.T) {
	s, _ := liveIdentity(t)
	r, _ := stageNew(t, s)
	leftover := filepath.Join(s.Dir, ReplaceDir, ".spec.json.tmp99")
	if err := os.WriteFile(leftover, []byte("partial"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := s.StageReplacement(r); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(leftover); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("leftover kept: %v", err)
	}
}

// Anything in a committed staging that is not one of its own regular
// files fails Open closed and is left as it is: another name, a symlink
// under a temporary file's name, a directory under a staged file's name.
func TestRollForwardFailsClosedOnForeignEntries(t *testing.T) {
	for name, plant := range map[string]func(t *testing.T, dir string){
		"foreign file": func(t *testing.T, dir string) {
			if err := os.WriteFile(filepath.Join(dir, "notes.txt"), nil, 0o600); err != nil {
				t.Fatal(err)
			}
		},
		"temp-named symlink": func(t *testing.T, dir string) {
			if err := os.Symlink("/etc/hosts", filepath.Join(dir, ".COMMITTED.tmp1")); err != nil {
				t.Fatal(err)
			}
		},
		"temp-named directory": func(t *testing.T, dir string) {
			if err := os.Mkdir(filepath.Join(dir, ".node.key.tmp1"), 0o700); err != nil {
				t.Fatal(err)
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			s, old := liveIdentity(t)
			_, primary := stageNew(t, s)
			renameHook = func(string) error { return errors.New("simulated crash") }
			t.Cleanup(func() { renameHook = nil })
			if err := s.CommitReplacement(primary); err == nil {
				t.Fatal("commit did not fail")
			}
			renameHook = nil
			staging := filepath.Join(s.Dir, ReplaceDir)
			plant(t, staging)
			before, _ := os.ReadDir(staging)
			dir := s.Dir
			s.Close()
			if s2, err := Open(dir); err == nil {
				s2.Close()
				t.Fatal("Open rolled forward past a foreign entry")
			}
			after, _ := os.ReadDir(staging)
			if len(after) != len(before) {
				t.Fatalf("staging changed: %d entries, was %d", len(after), len(before))
			}
			now := readLive(t, dir)
			for _, f := range replacedFiles {
				if !bytes.Equal(now[f], old[f]) {
					t.Fatalf("%s changed", f)
				}
			}
		})
	}
}
