package identity

import (
	"bytes"
	"crypto/ed25519"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"strings"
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
		if errors.Is(err, os.ErrNotExist) {
			continue // no receipt before a first re-enrollment
		}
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
	r := &Replacement{Key: priv, Spec: []byte(`{"v":1,"name":"new"}`), BootID: BootID(7, [8]byte{1}), NextSeq: 1, TokenHash: testTokenHash}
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
// uncommitted staging forward, and the staging is kept.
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
}

// A committed replacement is never re-staged over: it can only roll
// forward.
func TestCommittedReplacementOnlyRollsForward(t *testing.T) {
	s, _ := liveIdentity(t)
	r, primary := stageNew(t, s)
	renameHook = func(string) error { return errors.New("simulated crash") }
	t.Cleanup(func() { renameHook = nil })
	if err := s.CommitReplacement(primary); err == nil {
		t.Fatal("commit did not fail")
	}
	renameHook = nil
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

func snapshotDir(t *testing.T, dir string) map[string][]byte {
	t.Helper()
	out := map[string][]byte{}
	ents, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range ents {
		b, err := os.ReadFile(filepath.Join(dir, e.Name()))
		if err != nil {
			t.Fatal(err)
		}
		out[e.Name()] = b
	}
	return out
}

func sameDir(t *testing.T, dir string, want map[string][]byte) {
	t.Helper()
	got := snapshotDir(t, dir)
	if len(got) != len(want) {
		t.Fatalf("%s: %d entries, was %d", dir, len(got), len(want))
	}
	for k, v := range want {
		if !bytes.Equal(got[k], v) {
			t.Fatalf("%s/%s changed", dir, k)
		}
	}
}

// state/replace-pending as a symlink to a private directory holding a
// whole (here committed) staging is refused by every operation, and
// neither the target nor the live identity is touched: Open fails
// closed, StageReplacement and LoadReplacement refuse.
func TestSymlinkedStagingRefused(t *testing.T) {
	for _, committed := range []bool{false, true} {
		other, _ := liveIdentity(t)
		_, primary := stageNew(t, other)
		if committed {
			renameHook = func(string) error { return errors.New("simulated crash") }
			if err := other.CommitReplacement(primary); err == nil {
				t.Fatal("commit did not fail")
			}
			renameHook = nil
		}
		target := filepath.Join(other.Dir, ReplaceDir)
		targetBefore := snapshotDir(t, target)

		s, old := liveIdentity(t)
		if err := os.Symlink(target, filepath.Join(s.Dir, ReplaceDir)); err != nil {
			t.Fatal(err)
		}
		r, _ := stageNew2(t)
		if err := s.StageReplacement(r); err == nil {
			t.Fatalf("committed=%v: staged through a symlink", committed)
		}
		if got, err := s.LoadReplacement(); err == nil || got != nil {
			t.Fatalf("committed=%v: loaded through a symlink", committed)
		}
		dir := s.Dir
		s.Close()
		if s2, err := Open(dir); err == nil {
			s2.Close()
			t.Fatalf("committed=%v: Open accepted a symlinked staging", committed)
		}
		sameDir(t, target, targetBefore)
		now := readLive(t, dir)
		for _, f := range replacedFiles {
			if !bytes.Equal(now[f], old[f]) {
				t.Fatalf("committed=%v: live %s changed", committed, f)
			}
		}
		if fi, err := os.Lstat(filepath.Join(dir, ReplaceDir)); err != nil || fi.Mode()&os.ModeSymlink == 0 {
			t.Fatalf("committed=%v: the symlink itself was touched: %v", committed, err)
		}
	}
}

// A staged file that is a symlink is refused too.
func TestSymlinkedStagedFileRefused(t *testing.T) {
	s, _ := liveIdentity(t)
	stageNew(t, s)
	elsewhere := filepath.Join(t.TempDir(), "spec.json")
	if err := os.WriteFile(elsewhere, []byte(`{"v":1}`), 0o600); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(s.Dir, ReplaceDir, SpecFile)
	if err := os.Remove(p); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(elsewhere, p); err != nil {
		t.Fatal(err)
	}
	if _, err := s.LoadReplacement(); err == nil {
		t.Fatal("loaded a symlinked staged spec")
	}
}

func stageNew2(t *testing.T) (*Replacement, ed25519.PublicKey) {
	t.Helper()
	_, priv, _ := ed25519.GenerateKey(nil)
	_, primary, _ := ed25519.GenerateKey(nil)
	return &Replacement{Key: priv, Spec: []byte(`{"v":1,"name":"other"}`), TokenHash: testTokenHash}, primary.Public().(ed25519.PublicKey)
}

// testTokenHash is a token_hash for test stagings (a commit needs one).
var testTokenHash = strings.Repeat("5a", 32)

// A staging without a token_hash is not committed: its receipt would name
// no token.
func TestCommitNeedsTokenHash(t *testing.T) {
	s, old := liveIdentity(t)
	r, primary := stageNew(t, s)
	r.TokenHash = ""
	if err := s.StageReplacement(r); err != nil {
		t.Fatal(err)
	}
	if err := s.CommitReplacement(primary); err == nil {
		t.Fatal("committed a staging without a token_hash")
	}
	now := readLive(t, s.Dir)
	for f := range old {
		if !bytes.Equal(now[f], old[f]) {
			t.Fatalf("%s changed", f)
		}
	}
}

// A crash after a roll-forward removed the marker (the last file) leaves
// an empty staging directory: Open removes it, and the identity is the
// replaced one.
func TestOpenRemovesEmptyStaging(t *testing.T) {
	s, old := liveIdentity(t)
	if err := os.Mkdir(filepath.Join(s.Dir, ReplaceDir), 0o700); err != nil {
		t.Fatal(err)
	}
	dir := s.Dir
	s.Close()
	s2, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer s2.Close()
	if _, err := os.Lstat(filepath.Join(dir, ReplaceDir)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("empty staging kept: %v", err)
	}
	now := readLive(t, dir)
	for _, f := range replacedFiles {
		if !bytes.Equal(now[f], old[f]) {
			t.Fatalf("%s changed", f)
		}
	}
	// LoadReplacement removes one too.
	if err := os.Mkdir(filepath.Join(dir, ReplaceDir), 0o700); err != nil {
		t.Fatal(err)
	}
	if r, err := s2.LoadReplacement(); r != nil || err != nil {
		t.Fatalf("empty staging loaded as %+v, %v", r, err)
	}
	if _, err := os.Lstat(filepath.Join(dir, ReplaceDir)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("empty staging kept by LoadReplacement: %v", err)
	}
}

// next_seq stays within what a request may carry (below 2^53).
func TestReplacementNextSeqBounded(t *testing.T) {
	s, _ := liveIdentity(t)
	r, _ := stageNew(t, s)
	r.NextSeq = proto.MaxWireSize
	if err := s.StageReplacement(r); err != nil {
		t.Fatal(err)
	}
	if got, err := s.LoadReplacement(); err != nil || got.NextSeq != proto.MaxWireSize {
		t.Fatalf("next_seq MaxWireSize: %+v %v", got, err)
	}
	for _, v := range []uint64{proto.MaxWireSize + 1, math.MaxUint64} {
		r.NextSeq = v
		if err := s.StageReplacement(r); err == nil {
			t.Fatalf("staged next_seq %d", v)
		}
		rec := fmt.Sprintf(`{"v":1,"boot_id":%q,"next_seq":%d}`, r.BootID, v)
		if err := os.WriteFile(filepath.Join(s.Dir, ReplaceDir, ReplaceRecordFile), []byte(rec), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := s.LoadReplacement(); err == nil {
			t.Fatalf("loaded next_seq %d", v)
		}
	}
}

// A symlinked file inside an uncommitted staging fails Open closed; its
// target is never touched.
func TestUncommittedStagingWithSymlinkOpenRefused(t *testing.T) {
	s, old := liveIdentity(t)
	stageNew(t, s)
	target := filepath.Join(t.TempDir(), "elsewhere")
	if err := os.WriteFile(target, []byte("keep me"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(s.Dir, ReplaceDir, SpecFile)
	if err := os.Remove(link); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	dir := s.Dir
	s.Close()
	if s2, err := Open(dir); err == nil {
		s2.Close()
		t.Fatal("Open accepted a staging holding a symlink")
	}
	if b, err := os.ReadFile(target); err != nil || string(b) != "keep me" {
		t.Fatalf("symlink target touched: %q %v", b, err)
	}
	if fi, err := os.Lstat(link); err != nil || fi.Mode()&os.ModeSymlink == 0 {
		t.Fatalf("the symlink was removed: %v", err)
	}
	now := readLive(t, dir)
	for _, f := range replacedFiles {
		if !bytes.Equal(now[f], old[f]) {
			t.Fatalf("%s changed", f)
		}
	}
}

// commitMarkers writes what CommitReplacement writes before its renames:
// primary.pub, then (if marker) COMMITTED, as a crash would leave them.
func commitMarkers(t *testing.T, s *State, primary ed25519.PublicKey, marker bool) {
	t.Helper()
	if err := WriteFileDurable(s.replacePath(PrimaryPubFile), []byte(proto.B64U(primary)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if marker {
		if err := WriteFileDurable(s.replacePath(CommittedFile), []byte("1\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

// LoadReplacement returns the accepting primary a commit wrote into the
// staging (nil when none); a primary.pub that is not a private regular
// file holding a key is an error naming the staging, never ignored.
func TestLoadReplacementReadsStagedPrimary(t *testing.T) {
	s, _ := liveIdentity(t)
	_, primary := stageNew(t, s)
	if r, err := s.LoadReplacement(); err != nil || r.PrimaryPub != nil {
		t.Fatalf("no primary.pub staged: %v, %v", r, err)
	}
	commitMarkers(t, s, primary, false)
	if r, err := s.LoadReplacement(); err != nil || !r.PrimaryPub.Equal(primary) {
		t.Fatalf("staged primary.pub: %v, %v", r, err)
	}
	p := s.replacePath(PrimaryPubFile)
	for name, plant := range map[string]func() error{
		"corrupt":    func() error { return os.WriteFile(p, []byte("not a key\n"), 0o600) },
		"short":      func() error { return os.WriteFile(p, []byte(proto.B64U(primary[:16])+"\n"), 0o600) },
		"group-read": func() error { return os.Chmod(p, 0o640) },
		"symlink": func() error {
			os.Remove(p)
			return os.Symlink(filepath.Join(s.Dir, PrimaryPubFile), p)
		},
	} {
		commitMarkers(t, s, primary, false)
		os.Chmod(p, 0o600)
		if err := plant(); err != nil {
			t.Fatal(err)
		}
		if r, err := s.LoadReplacement(); err == nil || !strings.Contains(err.Error(), ReplaceDir) {
			t.Fatalf("%s primary.pub: %v, %v; want an error naming %s", name, r, err, ReplaceDir)
		}
		os.Remove(p)
	}
}

// HasStagedKey: a regular staged node.key only.
func TestHasStagedKey(t *testing.T) {
	s, _ := liveIdentity(t)
	if s.HasStagedKey() {
		t.Fatal("no staging, yet a staged key")
	}
	stageNew(t, s)
	if !s.HasStagedKey() {
		t.Fatal("a staged key not seen")
	}
	p := s.replacePath(KeyFile)
	os.Remove(p)
	if err := os.Symlink(filepath.Join(s.Dir, KeyFile), p); err != nil {
		t.Fatal(err)
	}
	if s.HasStagedKey() {
		t.Fatal("a symlinked node.key counted as staged")
	}
}

// A staging whose key write fails leaves no directory behind when it
// created it; an existing staging keeps its earlier key.
func TestStageKeyWriteFailure(t *testing.T) {
	s, _ := liveIdentity(t)
	stageWriteHook = func(name string) error {
		if name == KeyFile {
			return errors.New("simulated write failure")
		}
		return nil
	}
	t.Cleanup(func() { stageWriteHook = nil })
	_, priv, _ := ed25519.GenerateKey(nil)
	r := &Replacement{Key: priv, Spec: []byte(`{}`), BootID: BootID(7, [8]byte{1}), NextSeq: 1}
	if err := s.StageReplacement(r); err == nil {
		t.Fatal("staged through a failing key write")
	}
	if _, err := os.Lstat(filepath.Join(s.Dir, ReplaceDir)); !errors.Is(err, os.ErrNotExist) || s.HasStagedKey() {
		t.Fatalf("a fresh staging was left behind: %v", err)
	}
	stageWriteHook = nil
	old, _ := stageNew(t, s)
	stageWriteHook = func(name string) error {
		if name == KeyFile {
			return errors.New("simulated write failure")
		}
		return nil
	}
	if err := s.StageReplacement(r); err == nil {
		t.Fatal("staged through a failing key write")
	}
	if k, err := loadKeyFile(s.replacePath(KeyFile)); err != nil || !k.Equal(old.Key) || !s.HasStagedKey() {
		t.Fatalf("the earlier staged key is gone (%v)", err)
	}
}

// A committed replacement installs its receipt with the identity: the
// token only as a hash, the node, boot and primary key ids. It survives a
// failure of the final sync (the staging already gone) and a roll-forward
// by Open after a crash past the commit point alike.
func TestCommitInstallsReceipt(t *testing.T) {
	hash := testTokenHash
	for _, viaOpen := range []bool{false, true} {
		s, _ := liveIdentity(t)
		if rc, err := s.LoadReceipt(); err != nil || rc != nil {
			t.Fatalf("receipt before any re-enrollment: %v, %v", rc, err)
		}
		r, primary := stageNew(t, s)
		dir := s.Dir
		if viaOpen {
			renameHook = func(string) error { return errors.New("simulated crash") }
			if err := s.CommitReplacement(primary); err == nil {
				t.Fatal("no error from a crashed commit")
			}
			renameHook = nil
			s.Close()
			ns, err := Open(dir)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { ns.Close() })
			s = ns
		} else {
			// The final sync of the state directory fails: everything is
			// in place, the staging removed.
			n := 0
			syncDirHook = func(d string) error {
				if _, err := os.Lstat(filepath.Join(dir, ReplaceDir)); d == dir && errors.Is(err, os.ErrNotExist) {
					n++
					return errors.New("simulated sync failure")
				}
				return nil
			}
			err := s.CommitReplacement(primary)
			syncDirHook = nil
			if err == nil || n != 1 {
				t.Fatalf("commit: %v after %d failed final syncs", err, n)
			}
		}
		wantNew(t, dir, r, primary)
		rc, err := s.LoadReceipt()
		want := Receipt{V: 1, TokenHash: hash, NodeID: NodeID(r.Key), BootID: r.BootID, PrimaryKeyID: proto.KeyID(primary)}
		if err != nil || rc == nil || *rc != want {
			t.Fatalf("receipt %+v (%v), want %+v", rc, err, want)
		}
		if fi, err := os.Stat(filepath.Join(dir, ReceiptFile)); err != nil || fi.Mode().Perm() != 0o600 {
			t.Fatalf("receipt mode: %v %v", fi, err)
		}
	}
}

// A receipt that is not a private regular v1 receipt is an error.
func TestLoadReceiptRefusesBadFiles(t *testing.T) {
	s, _ := liveIdentity(t)
	p := filepath.Join(s.Dir, ReceiptFile)
	h, n, k := testTokenHash, strings.Repeat("ab", 32), strings.Repeat("cd", 32)
	valid := `{"v":1,"token_hash":"` + h + `","node_id":"` + n + `","boot_id":"","primary_key_id":"` + k + `"}`
	if err := os.WriteFile(p, []byte(valid), 0o600); err != nil {
		t.Fatal(err)
	}
	if rc, err := s.LoadReceipt(); err != nil || rc.NodeID != n {
		t.Fatalf("valid receipt: %+v, %v", rc, err)
	}
	for name, body := range map[string]string{
		"not json":             "x",
		"version":              strings.Replace(valid, `"v":1`, `"v":2`, 1),
		"no token_hash":        `{"v":1,"node_id":"` + n + `","boot_id":"","primary_key_id":"` + k + `"}`,
		"null token_hash":      strings.Replace(valid, `"`+h+`"`, `null`, 1),
		"empty token_hash":     strings.Replace(valid, h, "", 1),
		"short token_hash":     strings.Replace(valid, h, h[:62], 1),
		"uppercase token_hash": strings.Replace(valid, h, strings.ToUpper(h), 1),
		"invalid node_id":      strings.Replace(valid, n, "node-1", 1),
		"empty node_id":        strings.Replace(valid, n, "", 1),
		"invalid key id":       strings.Replace(valid, k, k[:63]+"g", 1),
		"no key id":            `{"v":1,"token_hash":"` + h + `","node_id":"` + n + `","boot_id":""}`,
		"invalid boot_id":      strings.Replace(valid, `"boot_id":""`, `"boot_id":"x"`, 1),
		"duplicate":            strings.Replace(valid, `"v":1`, `"v":1,"v":1`, 1),
		"unknown field":        strings.Replace(valid, `"v":1`, `"v":1,"token":"sne1.x"`, 1),
		"trailing":             valid + "{}",
		"TOKEN_HASH alone":     strings.Replace(valid, `"token_hash"`, `"TOKEN_HASH"`, 1),
		"mixed-case key":       strings.Replace(valid, `"node_id"`, `"Node_Id"`, 1),
		"TOKEN_HASH too":       strings.Replace(valid, `"v":1`, `"v":1,"TOKEN_HASH":"`+strings.Repeat("6b", 32)+`"`, 1),
		"null boot_id":         strings.Replace(valid, `"boot_id":""`, `"boot_id":null`, 1),
		"omitted boot_id":      strings.Replace(valid, `,"boot_id":""`, ``, 1),
		"numeric boot_id":      strings.Replace(valid, `"boot_id":""`, `"boot_id":0`, 1),
		"string v":             strings.Replace(valid, `"v":1`, `"v":"1"`, 1),
		"v true":               strings.Replace(valid, `"v":1`, `"v":true`, 1),
		"v 1.0":                strings.Replace(valid, `"v":1`, `"v":1.0`, 1),
		"v 01":                 strings.Replace(valid, `"v":1`, `"v":01`, 1),
		"array":                "[" + valid + "]",
		"null":                 "null",
	} {
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		if rc, err := s.LoadReceipt(); err == nil {
			t.Errorf("%s: %+v, want an error", name, rc)
		}
	}
	os.Chmod(p, 0o644)
	if _, err := s.LoadReceipt(); err == nil {
		t.Error("a world-readable receipt accepted")
	}
}

// The acceptance (primary.pub) is durable before anything else a commit
// writes: a commit stopped at its receipt leaves primary.pub staged, so
// the candidate is only ever finished, never sent again.
func TestCommitStagesPrimaryBeforeReceipt(t *testing.T) {
	s, old := liveIdentity(t)
	_, primary := stageNew(t, s)
	stageWriteHook = func(name string) error {
		if name == ReceiptFile {
			return errors.New("simulated crash")
		}
		return nil
	}
	t.Cleanup(func() { stageWriteHook = nil })
	if err := s.CommitReplacement(primary); err == nil {
		t.Fatal("no error from a commit stopped at its receipt")
	}
	if r, err := s.LoadReplacement(); err != nil || r == nil || !r.PrimaryPub.Equal(primary) {
		t.Fatalf("primary.pub not staged before the receipt: %+v, %v", r, err)
	}
	now := readLive(t, s.Dir)
	for f := range old {
		if !bytes.Equal(now[f], old[f]) {
			t.Fatalf("%s changed", f)
		}
	}
}

// StageAcceptedPrimary records the accepting primary in an open staging
// only.
func TestStageAcceptedPrimary(t *testing.T) {
	s, _ := liveIdentity(t)
	_, primary, _ := ed25519.GenerateKey(nil)
	pub := primary.Public().(ed25519.PublicKey)
	if err := s.StageAcceptedPrimary(pub); err == nil {
		t.Fatal("recorded a primary with nothing staged")
	}
	stageNew(t, s)
	if err := s.StageAcceptedPrimary(pub[:16]); err == nil {
		t.Fatal("recorded a 16-byte primary key")
	}
	if err := s.StageAcceptedPrimary(pub); err != nil {
		t.Fatal(err)
	}
	if r, err := s.LoadReplacement(); err != nil || !r.PrimaryPub.Equal(pub) {
		t.Fatalf("staged primary: %+v, %v", r, err)
	}
	if fi, err := os.Stat(s.replacePath(PrimaryPubFile)); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("primary.pub mode: %v %v", fi, err)
	}
}

// StagingSHA256 binds the staged node.key and spec.json: a tampered or
// partial staging fails closed naming ReplaceDir instead of mixing files.
func TestLoadReplacementRejectsKeySpecDigestMismatch(t *testing.T) {
	s, _ := liveIdentity(t)
	stageNew(t, s)
	specPath, keyPath := s.replacePath(SpecFile), s.replacePath(KeyFile)
	origSpec, err := os.ReadFile(specPath)
	if err != nil {
		t.Fatal(err)
	}
	origKey, err := os.ReadFile(keyPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(specPath, []byte(`{"v":1,"name":"tampered"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if r, err := s.LoadReplacement(); err == nil || r != nil || !strings.Contains(err.Error(), ReplaceDir) {
		t.Fatalf("tampered spec: %+v, %v; want failure naming %s", r, err, ReplaceDir)
	}
	if err := os.WriteFile(specPath, origSpec, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, append(append([]byte(nil), origKey...), '\n'), 0o600); err != nil {
		t.Fatal(err)
	}
	if r, err := s.LoadReplacement(); err == nil || r != nil || !strings.Contains(err.Error(), ReplaceDir) {
		t.Fatalf("tampered key: %+v, %v; want failure naming %s", r, err, ReplaceDir)
	}
	if err := os.WriteFile(keyPath, origKey, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(s.replacePath(StagingSHA256)); err != nil {
		t.Fatal(err)
	}
	if r, err := s.LoadReplacement(); err == nil || r != nil || !strings.Contains(err.Error(), ReplaceDir) {
		t.Fatalf("missing digest: %+v, %v; want failure naming %s", r, err, ReplaceDir)
	}
}

// Re-staging over a partial earlier staging clears stale primary.pub and
// receipt files instead of inheriting them for the new candidate.
func TestStageReplacementClearsStaleAcceptedPrimaryAndReceipt(t *testing.T) {
	s, _ := liveIdentity(t)
	_, oldPrimary := stageNew(t, s)
	if err := s.StageAcceptedPrimary(oldPrimary); err != nil {
		t.Fatal(err)
	}
	if err := WriteFileDurable(s.replacePath(ReceiptFile), []byte("stale\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, priv, _ := ed25519.GenerateKey(nil)
	r := &Replacement{Key: priv, Spec: []byte(`{"v":1,"name":"newer"}`), BootID: BootID(7, [8]byte{2}), NextSeq: 2, TokenHash: testTokenHash}
	if err := s.StageReplacement(r); err != nil {
		t.Fatal(err)
	}
	got, err := s.LoadReplacement()
	if err != nil || got == nil || !got.Key.Equal(priv) || !bytes.Equal(got.Spec, r.Spec) ||
		got.PrimaryPub != nil || got.BootID != r.BootID || got.NextSeq != 2 {
		t.Fatalf("replacement after re-stage = %+v, %v", got, err)
	}
	for _, stale := range []string{PrimaryPubFile, ReceiptFile} {
		if _, err := os.Lstat(s.replacePath(stale)); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("stale %s left in staging: %v", stale, err)
		}
	}
}

// A failure between writing the new key and the new spec leaves a staging
// that LoadReplacement refuses (no mixing old spec with new key).
func TestStageReplacementFailureFailsClosed(t *testing.T) {
	s, _ := liveIdentity(t)
	stageNew(t, s)
	stageWriteHook = func(name string) error {
		if name == SpecFile {
			return errors.New("simulated staging failure")
		}
		return nil
	}
	t.Cleanup(func() { stageWriteHook = nil })
	_, priv, _ := ed25519.GenerateKey(nil)
	r := &Replacement{Key: priv, Spec: []byte(`{"v":1,"name":"partial"}`), TokenHash: testTokenHash}
	if err := s.StageReplacement(r); err == nil {
		t.Fatal("staged through a failing spec write")
	}
	if got, err := s.LoadReplacement(); err == nil || got != nil || !strings.Contains(err.Error(), ReplaceDir) {
		t.Fatalf("partial staging loaded as %+v, %v; want failure naming %s", got, err, ReplaceDir)
	}
}
