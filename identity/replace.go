package identity

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/thinkseek/spawn-node/proto"
)

// A re-enrollment (`spawn-node enroll --replace`) replaces four files at
// once: node.key, spec.json, primary.pub and its receipt (ReceiptFile). It is staged in ReplaceDir
// (0700) and published as one transaction:
//
//  1. StageReplacement writes the candidate node.key and spec.json and
//     the attempt record (ReplaceRecordFile) into ReplaceDir, durably,
//     before the enrollment is sent; nothing live changes.
//  2. CommitReplacement adds the receipt and primary.pub (the primary has
//     accepted the candidate: primary.pub in ReplaceDir proves it), then
//     the durable CommittedFile marker — the commit point — and only then
//     renames the four files
//     over the live ones, syncs the state directory and removes ReplaceDir.
//  3. Open rolls a committed replacement forward: after a crash anywhere
//     after the marker, the renames not done yet are done before anything
//     reads the identity, so it is never a mix of old and new files.
//
// Before the marker the live identity is untouched; a later
// StageReplacement replaces the staging.
const (
	ReplaceDir        = "replace-pending"
	ReplaceRecordFile = "replace.json"
	CommittedFile     = "COMMITTED"
	// SpecFile is the spec sent at enrollment (enroll.SpecFile).
	SpecFile = "spec.json"
	// ReceiptFile records the last finished re-enrollment (Receipt).
	ReceiptFile = "replace-receipt.json"
	// StagingSHA256 holds the SHA-256 over the staged node.key and
	// spec.json so a partial re-stage fails closed instead of mixing
	// old and new files.
	StagingSHA256 = "staging.sha256"
	// StagingSHA256File aliases StagingSHA256.
	StagingSHA256File = StagingSHA256
)

// replacedFiles are the live files a committed replacement renames into
// place, in order (primary.pub last, as in a first enrollment).
var replacedFiles = []string{KeyFile, SpecFile, ReceiptFile, PrimaryPubFile}

// stagingTempRE matches what WriteFileDurable leaves behind when a crash
// stops it before its rename: "." + name + ".tmp" + os.CreateTemp's digits.
var stagingTempRE = regexp.MustCompile(`^\.(node\.key|spec\.json|primary\.pub|replace-receipt\.json|replace\.json|COMMITTED|staging\.sha256)\.tmp[0-9]+$`)

func stagedKeySpecSHA256(keyPEM, spec []byte) string {
	h := sha256.New()
	h.Write(keyPEM)
	h.Write(spec)
	return hex.EncodeToString(h.Sum(nil))
}

// stagingEntries checks every entry of the staging directory dir before
// anything acts on it: only the staging's own names and the temporary
// files an interrupted WriteFileDurable leaves (.<name>.tmp<digits>),
// each a regular file (never a symlink or a directory). Anything else
// fails closed, untouched. It returns the own names and the temporary
// files apart.
func stagingEntries(dir string) (own, temps []string, err error) {
	ents, err := os.ReadDir(dir)
	if err != nil {
		return nil, nil, err
	}
	for _, e := range ents {
		n := e.Name()
		known := n == CommittedFile || n == ReplaceRecordFile || n == StagingSHA256 || slices.Contains(replacedFiles, n)
		temp := stagingTempRE.MatchString(n)
		if !known && !temp {
			return nil, nil, fmt.Errorf("%s: unexpected entry %q", ReplaceDir, n)
		}
		fi, err := os.Lstat(filepath.Join(dir, n))
		if err != nil {
			return nil, nil, err
		}
		if !fi.Mode().IsRegular() {
			return nil, nil, fmt.Errorf("%s: %q is not a regular file", ReplaceDir, n)
		}
		if temp {
			temps = append(temps, n)
		} else {
			own = append(own, n)
		}
	}
	return own, temps, nil
}

// cleanStaging checks the staging (stagingEntries) and removes the
// temporary files an interrupted write left in it.
func cleanStaging(dir string) error {
	_, temps, err := stagingEntries(dir)
	if err != nil {
		return err
	}
	for _, n := range temps {
		if err := os.Remove(filepath.Join(dir, n)); err != nil {
			return err
		}
	}
	return nil
}

// openStaging checks the staging directory of s, if any: a private
// directory of its own (never a symlink) holding only valid entries. An
// empty one (a crash after a roll-forward removed its last file) is
// removed. exists reports a staging that is still there.
func (s *State) openStaging() (exists bool, err error) {
	dir := filepath.Join(s.Dir, ReplaceDir)
	if _, err := os.Lstat(dir); errors.Is(err, os.ErrNotExist) {
		return false, nil
	} else if err != nil {
		return false, err
	}
	if err := checkPrivate(dir, true); err != nil {
		return false, err
	}
	own, temps, err := stagingEntries(dir)
	if err != nil {
		return false, err
	}
	if len(own)+len(temps) > 0 {
		return true, nil
	}
	if err := os.Remove(dir); err != nil {
		return false, err
	}
	return false, syncDir(s.Dir)
}

// renameHook, when set (tests), runs before each roll-forward rename and
// may fail it, simulating a crash part way through.
var renameHook func(name string) error

// stageWriteHook, when set (tests), runs before each staged file is
// written (by StageReplacement, StageAcceptedPrimary, CommitReplacement)
// and may fail the write; syncDirHook likewise fails syncDir.
var (
	stageWriteHook func(name string) error
	syncDirHook    func(dir string) error
)

// stageWrite is WriteFileDurable (or the key write) of a staged file,
// behind stageWriteHook.
func stageWrite(name string, write func() error) error {
	if stageWriteHook != nil {
		if err := stageWriteHook(name); err != nil {
			return err
		}
	}
	return write()
}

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
	// TokenHash is the lower-hex SHA-256 of the raw token of the run that
	// staged it ("" if not recorded); never the token itself.
	TokenHash string
	// PrimaryPub is the primary that accepted the candidate, when a
	// commit wrote it into the staging and did not finish (nil if none):
	// its presence proves the acceptance.
	PrimaryPub ed25519.PublicKey
}

type replaceRecord struct {
	V         int    `json:"v"`
	BootID    string `json:"boot_id"`
	NextSeq   uint64 `json:"next_seq"`
	PinPrefix string `json:"pin_prefix,omitempty"`
	TokenHash string `json:"token_hash,omitempty"`
}

// Receipt is state/replace-receipt.json: the last re-enrollment that
// finished, installed with its identity. It holds no secret: the token
// only as its SHA-256, and public identifiers.
type Receipt struct {
	V            int    `json:"v"`
	TokenHash    string `json:"token_hash"`
	NodeID       string `json:"node_id"`
	BootID       string `json:"boot_id"`
	PrimaryKeyID string `json:"primary_key_id"`
}

// LoadReceipt reads state/replace-receipt.json (nil when none). Anything
// but a private regular file holding exactly a v1 receipt is an error: one
// JSON object of exactly its five keys (case for case; no duplicate,
// missing, null or unknown key, nothing after it), a 64-hex
// token_hash, node_id and primary_key_id (SHA-256 hex, as NodeID and
// proto.KeyID make them) and a boot_id that is "" or 32 hex.
func (s *State) LoadReceipt() (*Receipt, error) {
	p := s.path(ReceiptFile)
	if _, err := os.Lstat(p); errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err := checkPrivate(p, false); err != nil {
		return nil, err
	}
	b, err := os.ReadFile(p)
	if err != nil {
		return nil, err
	}
	rc, ok := parseReceipt(b)
	if !ok {
		return nil, fmt.Errorf("%s: unreadable", ReceiptFile)
	}
	return rc, nil
}

// parseReceipt decodes exactly the five receipt keys, matched case for
// case (encoding/json alone folds case and takes null or an omitted key
// for ""): v the integer 1 and four explicit strings.
func parseReceipt(b []byte) (*Receipt, bool) {
	var raw map[string]json.RawMessage
	if proto.ValidateJSON(b) != nil || json.Unmarshal(b, &raw) != nil || len(raw) != 5 {
		return nil, false
	}
	if v, ok := raw["v"]; !ok || string(bytes.TrimSpace(v)) != "1" {
		return nil, false
	}
	str := func(key string) (string, bool) {
		v := bytes.TrimSpace(raw[key])
		var s string
		if len(v) == 0 || v[0] != '"' || json.Unmarshal(v, &s) != nil {
			return "", false
		}
		return s, true
	}
	rc := &Receipt{V: 1}
	var ok [4]bool
	rc.TokenHash, ok[0] = str("token_hash")
	rc.NodeID, ok[1] = str("node_id")
	rc.BootID, ok[2] = str("boot_id")
	rc.PrimaryKeyID, ok[3] = str("primary_key_id")
	if ok != [4]bool{true, true, true, true} || !proto.IsLowerHex(rc.TokenHash, 64) || !proto.IsLowerHex(rc.NodeID, 64) ||
		!proto.IsLowerHex(rc.PrimaryKeyID, 64) || (rc.BootID != "" && !proto.IsLowerHex(rc.BootID, 32)) {
		return nil, false
	}
	return rc, true
}

func validTokenHash(h string) bool { return h == "" || proto.IsLowerHex(h, 64) }

func (s *State) replacePath(name string) string { return filepath.Join(s.Dir, ReplaceDir, name) }

// LoadReplacement reads the staged replacement (nil when none). A staging
// that is not whole (a crash while staging) is reported as an error naming
// the directory, never guessed at.
func (s *State) LoadReplacement() (*Replacement, error) {
	if exists, err := s.openStaging(); err != nil || !exists {
		return nil, err
	}
	for _, f := range []string{KeyFile, SpecFile, ReplaceRecordFile, StagingSHA256} {
		if err := checkPrivate(s.replacePath(f), false); err != nil {
			return nil, fmt.Errorf("%s: %w", ReplaceDir, err)
		}
	}
	keyRaw, err := os.ReadFile(s.replacePath(KeyFile))
	if err != nil {
		return nil, fmt.Errorf("%s: %w", ReplaceDir, err)
	}
	spec, err := os.ReadFile(s.replacePath(SpecFile))
	if err != nil {
		return nil, fmt.Errorf("%s: %w", ReplaceDir, err)
	}
	digestRaw, err := os.ReadFile(s.replacePath(StagingSHA256))
	if err != nil {
		return nil, fmt.Errorf("%s: %w", ReplaceDir, err)
	}
	if strings.TrimSpace(string(digestRaw)) != stagedKeySpecSHA256(keyRaw, spec) {
		return nil, fmt.Errorf("%s: %s does not match staged %s and %s", ReplaceDir, StagingSHA256, KeyFile, SpecFile)
	}
	priv, err := loadKeyFile(s.replacePath(KeyFile))
	if err != nil {
		return nil, fmt.Errorf("%s: %w", ReplaceDir, err)
	}
	b, err := os.ReadFile(s.replacePath(ReplaceRecordFile))
	if err != nil {
		return nil, fmt.Errorf("%s: %w", ReplaceDir, err)
	}
	var rec replaceRecord
	if err := json.Unmarshal(b, &rec); err != nil || rec.V != 1 || (rec.BootID != "" && !proto.IsLowerHex(rec.BootID, 32)) ||
		(rec.PinPrefix != "" && !proto.IsLowerHex(rec.PinPrefix, 32)) || rec.NextSeq > proto.MaxWireSize || !validTokenHash(rec.TokenHash) {
		return nil, fmt.Errorf("%s/%s: unreadable", ReplaceDir, ReplaceRecordFile)
	}
	r := &Replacement{Key: priv, Spec: spec, BootID: rec.BootID, NextSeq: rec.NextSeq, PinPrefix: rec.PinPrefix, TokenHash: rec.TokenHash}
	// primary.pub, when there, is the accepting primary of a commit that
	// did not finish: a file that is not a private regular file holding a
	// key is an error, never ignored (only its absence is).
	p := s.replacePath(PrimaryPubFile)
	if _, err := os.Lstat(p); err == nil {
		if err := checkPrivate(p, false); err != nil {
			return nil, fmt.Errorf("%s: %w", ReplaceDir, err)
		}
		if r.PrimaryPub, err = readPrimaryPub(p); err != nil {
			return nil, fmt.Errorf("%s: %w", ReplaceDir, err)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("%s: %w", ReplaceDir, err)
	}
	return r, nil
}

// HasStagedKey reports whether a candidate key is staged: ReplaceDir
// holds a node.key that is a regular file (not followed if a symlink).
func (s *State) HasStagedKey() bool {
	fi, err := os.Lstat(s.replacePath(KeyFile))
	return err == nil && fi.Mode().IsRegular()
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
	if r.NextSeq > proto.MaxWireSize { // a seq is below 2^53
		return errors.New("replacement: next_seq out of range")
	}
	if !validTokenHash(r.TokenHash) {
		return errors.New("replacement: invalid token_hash")
	}
	dir := filepath.Join(s.Dir, ReplaceDir)
	created := true
	if err := os.Mkdir(dir, 0o700); errors.Is(err, os.ErrExist) {
		created = false
	} else if err != nil {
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
	for _, stale := range []string{StagingSHA256, PrimaryPubFile, ReceiptFile, ReplaceRecordFile} {
		if err := os.Remove(s.replacePath(stale)); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	if err := stageWrite(KeyFile, func() error { return writeKeyFile(s.replacePath(KeyFile), r.Key) }); err != nil {
		if created {
			// Best effort: no staging is left without a key (os.Remove
			// only removes an empty directory).
			_ = os.Remove(dir)
		}
		return err
	}
	if err := stageWrite(SpecFile, func() error { return WriteFileDurable(s.replacePath(SpecFile), r.Spec, 0o600) }); err != nil {
		return err
	}
	keyRaw, err := os.ReadFile(s.replacePath(KeyFile))
	if err != nil {
		return err
	}
	digest := stagedKeySpecSHA256(keyRaw, r.Spec) + "\n"
	if err := stageWrite(StagingSHA256, func() error { return WriteFileDurable(s.replacePath(StagingSHA256), []byte(digest), 0o600) }); err != nil {
		return err
	}
	rec, _ := json.Marshal(replaceRecord{V: 1, BootID: r.BootID, NextSeq: r.NextSeq, PinPrefix: r.PinPrefix, TokenHash: r.TokenHash})
	if err := stageWrite(ReplaceRecordFile, func() error { return WriteFileDurable(s.replacePath(ReplaceRecordFile), rec, 0o600) }); err != nil {
		return err
	}
	return syncDir(s.Dir)
}

// StageAcceptedPrimary durably records, in the open staging, the primary
// that accepted its candidate (primary.pub; see Replacement.PrimaryPub):
// from then on the candidate is only ever committed, never sent again.
func (s *State) StageAcceptedPrimary(primary ed25519.PublicKey) error {
	if len(primary) != ed25519.PublicKeySize {
		return errors.New("primary key: want 32 bytes")
	}
	exists, err := s.openStaging()
	if err != nil {
		return err
	}
	if !exists {
		return errors.New("replacement: nothing staged")
	}
	return s.writeStagedPrimary(primary)
}

func (s *State) writeStagedPrimary(primary ed25519.PublicKey) error {
	return stageWrite(PrimaryPubFile, func() error {
		return WriteFileDurable(s.replacePath(PrimaryPubFile), []byte(proto.B64U(primary)+"\n"), 0o600)
	})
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
	if r.TokenHash == "" { // the receipt always names the token
		return errors.New("replacement: no token_hash staged")
	}
	if err := s.writeStagedPrimary(primary); err != nil {
		return err
	}
	receipt, _ := json.Marshal(Receipt{V: 1, TokenHash: r.TokenHash, NodeID: NodeID(r.Key), BootID: r.BootID, PrimaryKeyID: proto.KeyID(primary)})
	if err := stageWrite(ReceiptFile, func() error { return WriteFileDurable(s.replacePath(ReceiptFile), append(receipt, '\n'), 0o600) }); err != nil {
		return err
	}
	if err := WriteFileDurable(s.replacePath(CommittedFile), []byte("1\n"), 0o600); err != nil {
		return err
	}
	return s.rollForward()
}

// rollForward finishes a committed replacement (nothing without one):
// every staged file still there is renamed over the live one, the state
// directory is synced, and only then the staging is removed, its
// COMMITTED marker last.
func (s *State) rollForward() error {
	// A staging that is not a private directory of its own (a symlink
	// anywhere else) or holds anything but its own regular files fails
	// Open closed, committed or not; an empty one is removed.
	if exists, err := s.openStaging(); err != nil || !exists {
		return err
	}
	dir := filepath.Join(s.Dir, ReplaceDir)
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
	// Everything but the marker goes first: once the marker is removed the
	// directory is empty, and an empty staging left by a crash here is
	// removed by the next openStaging.
	if err := cleanStaging(dir); err != nil {
		return err
	}
	for _, leftover := range []string{ReplaceRecordFile, StagingSHA256} {
		if err := os.Remove(filepath.Join(dir, leftover)); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	// Barrier: those removals are durable before the marker's, so a power
	// loss never keeps replace.json while losing COMMITTED.
	if err := syncDir(dir); err != nil {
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
	if syncDirHook != nil {
		if err := syncDirHook(dir); err != nil {
			return err
		}
	}
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}
