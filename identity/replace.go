package identity

import (
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"

	"github.com/thinkseek/spawn-node/proto"
)

// A re-enrollment (`spawn-node enroll --replace`) replaces three files at
// once: node.key, spec.json and primary.pub. It is staged in ReplaceDir
// (0700) and published as one transaction:
//
//  1. StageReplacement writes the candidate node.key and spec.json and
//     the attempt record (ReplaceRecordFile) into ReplaceDir, durably,
//     before the enrollment is sent; nothing live changes.
//  2. CommitReplacement adds primary.pub, then the durable CommittedFile
//     marker — the commit point — and only then renames the three files
//     over the live ones, syncs the state directory and removes ReplaceDir.
//  3. Open rolls a committed replacement forward: after a crash anywhere
//     after the marker, the renames not done yet are done before anything
//     reads the identity, so it is never a mix of old and new files.
//
// Before the marker the live identity is untouched; DiscardReplacement
// drops the staging.
const (
	ReplaceDir        = "replace-pending"
	ReplaceRecordFile = "replace.json"
	CommittedFile     = "COMMITTED"
	// SpecFile is the spec sent at enrollment (enroll.SpecFile).
	SpecFile = "spec.json"
)

// replacedFiles are the live files a committed replacement renames into
// place, in order (primary.pub last, as in a first enrollment).
var replacedFiles = []string{KeyFile, SpecFile, PrimaryPubFile}

// stagingTempRE matches what WriteFileDurable leaves behind when a crash
// stops it before its rename: "." + name + ".tmp" + os.CreateTemp's digits.
var stagingTempRE = regexp.MustCompile(`^\.(node\.key|spec\.json|primary\.pub|replace\.json|COMMITTED)\.tmp[0-9]+$`)

// cleanStaging removes the temporary files an interrupted write left in
// the staging directory dir and checks what remains: only the staging's
// own names, each a regular file. Anything else (another name, a
// symlink, a directory) fails closed, untouched.
func cleanStaging(dir string) error {
	ents, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	for _, e := range ents {
		n := e.Name()
		known := n == CommittedFile || n == ReplaceRecordFile || slices.Contains(replacedFiles, n)
		temp := stagingTempRE.MatchString(n)
		if !known && !temp {
			return fmt.Errorf("%s: unexpected entry %q", ReplaceDir, n)
		}
		p := filepath.Join(dir, n)
		fi, err := os.Lstat(p)
		if err != nil {
			return err
		}
		if !fi.Mode().IsRegular() {
			return fmt.Errorf("%s: %q is not a regular file", ReplaceDir, n)
		}
		if temp {
			if err := os.Remove(p); err != nil {
				return err
			}
		}
	}
	return nil
}

// renameHook, when set (tests), runs before each roll-forward rename and
// may fail it, simulating a crash part way through.
var renameHook func(name string) error

// Replacement is a staged re-enrollment.
type Replacement struct {
	Key ed25519.PrivateKey // the candidate node key
	// Spec is the spec the enrollment was (or will be) sent with.
	Spec []byte
	// BootID is the boot the enrollment was sent under ("" if it never
	// was), and NextSeq the next sequence number a request under that
	// boot may use (a probe of the attempt's outcome).
	BootID  string
	NextSeq uint64
	// PinPrefix is the hex of the token's 16-byte pin (the primary the
	// attempt targets); "" from a staging that did not record it.
	PinPrefix string
}

type replaceRecord struct {
	V         int    `json:"v"`
	BootID    string `json:"boot_id"`
	NextSeq   uint64 `json:"next_seq"`
	PinPrefix string `json:"pin_prefix,omitempty"`
}

func (s *State) replacePath(name string) string { return filepath.Join(s.Dir, ReplaceDir, name) }

// LoadReplacement reads the staged replacement (nil when none). A staging
// that is not whole (a crash while staging) is reported as an error naming
// the directory, never guessed at.
func (s *State) LoadReplacement() (*Replacement, error) {
	dir := filepath.Join(s.Dir, ReplaceDir)
	if _, err := os.Lstat(dir); errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err := checkPrivate(dir, true); err != nil {
		return nil, err
	}
	for _, f := range []string{KeyFile, SpecFile, ReplaceRecordFile} {
		if err := checkPrivate(s.replacePath(f), false); err != nil {
			return nil, fmt.Errorf("%s: %w", ReplaceDir, err)
		}
	}
	priv, err := loadKeyFile(s.replacePath(KeyFile))
	if err != nil {
		return nil, fmt.Errorf("%s: %w", ReplaceDir, err)
	}
	spec, err := os.ReadFile(s.replacePath(SpecFile))
	if err != nil {
		return nil, fmt.Errorf("%s: %w", ReplaceDir, err)
	}
	b, err := os.ReadFile(s.replacePath(ReplaceRecordFile))
	if err != nil {
		return nil, fmt.Errorf("%s: %w", ReplaceDir, err)
	}
	var rec replaceRecord
	if err := json.Unmarshal(b, &rec); err != nil || rec.V != 1 || (rec.BootID != "" && !proto.IsLowerHex(rec.BootID, 32)) ||
		(rec.PinPrefix != "" && !proto.IsLowerHex(rec.PinPrefix, 32)) {
		return nil, fmt.Errorf("%s/%s: unreadable", ReplaceDir, ReplaceRecordFile)
	}
	return &Replacement{Key: priv, Spec: spec, BootID: rec.BootID, NextSeq: rec.NextSeq, PinPrefix: rec.PinPrefix}, nil
}

// StageReplacement durably writes r into ReplaceDir (creating it 0700),
// replacing any earlier staging. The live identity is not touched.
func (s *State) StageReplacement(r *Replacement) error {
	if len(r.Key) != ed25519.PrivateKeySize {
		return errors.New("replacement: want an Ed25519 node key")
	}
	if r.BootID != "" && !proto.IsLowerHex(r.BootID, 32) {
		return errors.New("replacement: invalid boot_id")
	}
	if r.PinPrefix != "" && !proto.IsLowerHex(r.PinPrefix, 32) {
		return errors.New("replacement: invalid pin_prefix")
	}
	dir := filepath.Join(s.Dir, ReplaceDir)
	if err := os.Mkdir(dir, 0o700); err != nil && !errors.Is(err, os.ErrExist) {
		return err
	}
	if err := checkPrivate(dir, true); err != nil { // never through a symlink
		return err
	}
	if _, err := os.Lstat(filepath.Join(dir, CommittedFile)); err == nil {
		return errors.New("replacement: a committed replacement is not rolled forward yet")
	}
	if err := cleanStaging(dir); err != nil {
		return err
	}
	if err := writeKeyFile(s.replacePath(KeyFile), r.Key); err != nil {
		return err
	}
	if err := WriteFileDurable(s.replacePath(SpecFile), r.Spec, 0o600); err != nil {
		return err
	}
	rec, _ := json.Marshal(replaceRecord{V: 1, BootID: r.BootID, NextSeq: r.NextSeq, PinPrefix: r.PinPrefix})
	if err := WriteFileDurable(s.replacePath(ReplaceRecordFile), rec, 0o600); err != nil {
		return err
	}
	return syncDir(s.Dir)
}

// DiscardReplacement removes an uncommitted staging (nothing if none).
func (s *State) DiscardReplacement() error {
	dir := filepath.Join(s.Dir, ReplaceDir)
	if _, err := os.Lstat(dir); errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err := checkPrivate(dir, true); err != nil { // never through a symlink
		return err
	}
	if _, err := os.Lstat(filepath.Join(dir, CommittedFile)); err == nil {
		return errors.New("replacement: committed; it rolls forward, it is not discarded")
	}
	if err := os.RemoveAll(dir); err != nil {
		return err
	}
	return syncDir(s.Dir)
}

// CommitReplacement publishes the staged replacement with primary pinned:
// it writes primary.pub into the staging, makes the commit durable (the
// marker), then rolls it forward over the live files. Once it returns nil
// the new identity is in place; if it fails after the marker, the next
// Open finishes it.
func (s *State) CommitReplacement(primary ed25519.PublicKey) error {
	if len(primary) != ed25519.PublicKeySize {
		return errors.New("primary key: want 32 bytes")
	}
	r, err := s.LoadReplacement()
	if err != nil {
		return err
	}
	if r == nil {
		return errors.New("replacement: nothing staged")
	}
	if err := WriteFileDurable(s.replacePath(PrimaryPubFile), []byte(proto.B64U(primary)+"\n"), 0o600); err != nil {
		return err
	}
	if err := WriteFileDurable(s.replacePath(CommittedFile), []byte("1\n"), 0o600); err != nil {
		return err
	}
	return s.rollForward()
}

// rollForward finishes a committed replacement (nothing without one):
// every staged file still there is renamed over the live one, the state
// directory is synced, and only then the staging is removed.
func (s *State) rollForward() error {
	dir := filepath.Join(s.Dir, ReplaceDir)
	if _, err := os.Lstat(dir); errors.Is(err, os.ErrNotExist) {
		return nil
	} else if err != nil {
		return err
	}
	// A staging that is not a private directory of its own (a symlink
	// anywhere else) fails Open closed, committed or not.
	if err := checkPrivate(dir, true); err != nil {
		return err
	}
	if _, err := os.Lstat(filepath.Join(dir, CommittedFile)); errors.Is(err, os.ErrNotExist) {
		return nil
	} else if err != nil {
		return err
	}
	if err := cleanStaging(dir); err != nil {
		return fmt.Errorf("%w; not rolled forward", err)
	}
	for _, name := range replacedFiles {
		src := filepath.Join(dir, name)
		if _, err := os.Lstat(src); errors.Is(err, os.ErrNotExist) {
			continue // renamed before a crash
		}
		if err := checkPrivate(src, false); err != nil {
			return err
		}
		if renameHook != nil {
			if err := renameHook(name); err != nil {
				return err
			}
		}
		if err := os.Rename(src, filepath.Join(s.Dir, name)); err != nil {
			return err
		}
	}
	if err := syncDir(s.Dir); err != nil {
		return err
	}
	if err := os.Remove(filepath.Join(dir, ReplaceRecordFile)); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err := os.Remove(filepath.Join(dir, CommittedFile)); err != nil {
		return err
	}
	if err := os.Remove(dir); err != nil {
		return err
	}
	return syncDir(s.Dir)
}

func syncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}
