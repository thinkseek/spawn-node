package cas

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"math"
	"slices"
	"strconv"
	"strings"
	"sync"
)

const (
	treeMagic     = "spawn-tree-v1\n"
	snapshotMagic = "spawn-snapshot-v1\n"
)

// TreeEntryKind identifies an entry type in a canonical spawn-tree-v1 node.
type TreeEntryKind byte

const (
	TreeEntryFile       TreeEntryKind = 'f'
	TreeEntryExecutable TreeEntryKind = 'x'
	TreeEntrySymlink    TreeEntryKind = 'l'
	TreeEntryDir        TreeEntryKind = 'd'
	TreeEntryGitlink    TreeEntryKind = 'g'
)

// GitMode returns the canonical Git file mode string for k.
func (k TreeEntryKind) GitMode() (string, error) {
	switch k {
	case TreeEntryFile:
		return "100644", nil
	case TreeEntryExecutable:
		return "100755", nil
	case TreeEntrySymlink:
		return "120000", nil
	case TreeEntryDir:
		return "40000", nil
	case TreeEntryGitlink:
		return "160000", nil
	default:
		return "", fmt.Errorf("%w: unknown tree entry kind %q", ErrBadFormat, k)
	}
}

func isValidTreeEntryKind(k TreeEntryKind) bool {
	switch k {
	case TreeEntryFile, TreeEntryExecutable, TreeEntrySymlink, TreeEntryDir, TreeEntryGitlink:
		return true
	default:
		return false
	}
}

// TreeEntry represents one entry inside a canonical spawn-tree-v1 node.
type TreeEntry struct {
	Kind TreeEntryKind
	Name []byte
	ID   [sha256.Size]byte
	Size uint64
}

// NewFileEntry constructs a regular non-executable file entry ('f', 100644).
func NewFileEntry(name []byte, d Digest, size uint64) TreeEntry {
	return TreeEntry{Kind: TreeEntryFile, Name: slices.Clone(name), ID: d.raw, Size: size}
}

// NewExecutableEntry constructs an executable file entry ('x', 100755).
func NewExecutableEntry(name []byte, d Digest, size uint64) TreeEntry {
	return TreeEntry{Kind: TreeEntryExecutable, Name: slices.Clone(name), ID: d.raw, Size: size}
}

// NewSymlinkEntry constructs a symbolic link entry ('l', 120000).
func NewSymlinkEntry(name []byte, targetDigest Digest, targetLen uint64) TreeEntry {
	return TreeEntry{Kind: TreeEntrySymlink, Name: slices.Clone(name), ID: targetDigest.raw, Size: targetLen}
}

// NewDirEntry constructs a non-empty subdirectory entry ('d', 40000, size 0).
func NewDirEntry(name []byte, treeDigest Digest) TreeEntry {
	return TreeEntry{Kind: TreeEntryDir, Name: slices.Clone(name), ID: treeDigest.raw, Size: 0}
}

// NewGitlinkEntry constructs a gitlink submodule entry ('g', 160000),
// accepting a 20-byte (SHA-1) or 32-byte (SHA-256) commit OID.
func NewGitlinkEntry(name []byte, oid []byte) (TreeEntry, error) {
	if len(oid) != 20 && len(oid) != 32 {
		return TreeEntry{}, fmt.Errorf("%w: gitlink oid must be 20 or 32 bytes", ErrBadFormat)
	}
	var id [sha256.Size]byte
	copy(id[:], oid)
	return TreeEntry{
		Kind: TreeEntryGitlink,
		Name: slices.Clone(name),
		ID:   id,
		Size: uint64(len(oid)),
	}, nil
}

// Digest returns the SHA-256 content digest for File/Executable/Symlink/Dir entries.
func (e TreeEntry) Digest() (Digest, bool) {
	if e.Kind == TreeEntryGitlink {
		return Digest{}, false
	}
	return FromRawSHA256(e.ID), true
}

// GitlinkOID returns the raw 20- or 32-byte commit OID when e is a Gitlink.
func (e TreeEntry) GitlinkOID() ([]byte, bool) {
	if e.Kind != TreeEntryGitlink {
		return nil, false
	}
	if e.Size != 20 && e.Size != 32 {
		return nil, false
	}
	return e.ID[:int(e.Size)], true
}

// IsValidEntryName validates a single spawn-tree-v1 component name.
func IsValidEntryName(name []byte) bool {
	if len(name) == 0 || len(name) > math.MaxUint16 {
		return false
	}
	for _, b := range name {
		if b == '/' || b == 0 {
			return false
		}
	}
	if bytes.Equal(name, []byte(".")) || bytes.Equal(name, []byte("..")) {
		return false
	}
	end := len(name)
	for end > 0 && (name[end-1] == '.' || name[end-1] == ' ') {
		end--
	}
	trimmed := name[:end]
	if len(trimmed) == 4 &&
		trimmed[0] == '.' &&
		(trimmed[1] == 'g' || trimmed[1] == 'G') &&
		(trimmed[2] == 'i' || trimmed[2] == 'I') &&
		(trimmed[3] == 't' || trimmed[3] == 'T') {
		return false
	}
	return true
}

var (
	emptyTreeOnce sync.Once
	emptyTreeDig  Digest
)

// EmptyTreeDigest returns the SHA-256 digest of the canonical 0-entry tree.
func EmptyTreeDigest() Digest {
	emptyTreeOnce.Do(func() {
		var raw [len(treeMagic) + 4]byte
		copy(raw[:], treeMagic)
		emptyTreeDig = SHA256Of(raw[:])
	})
	return emptyTreeDig
}

func validateTreeEntry(e TreeEntry, emptyTreeRaw [sha256.Size]byte) error {
	if !isValidTreeEntryKind(e.Kind) {
		return fmt.Errorf("%w: invalid tree entry kind %d", ErrBadFormat, e.Kind)
	}
	if !IsValidEntryName(e.Name) {
		return fmt.Errorf("%w: invalid tree entry name %q", ErrBadFormat, e.Name)
	}
	switch e.Kind {
	case TreeEntryDir:
		if e.Size != 0 {
			return fmt.Errorf("%w: directory entry size must be 0", ErrBadFormat)
		}
		if e.ID == emptyTreeRaw {
			return fmt.Errorf("%w: empty subdirectory entry is forbidden", ErrBadFormat)
		}
	case TreeEntryGitlink:
		if e.Size != 20 && e.Size != 32 {
			return fmt.Errorf("%w: gitlink size %d must be 20 or 32", ErrBadFormat, e.Size)
		}
		for _, b := range e.ID[int(e.Size):] {
			if b != 0 {
				return fmt.Errorf("%w: non-zero padding in gitlink id", ErrBadFormat)
			}
		}
	}
	return nil
}

// Tree is a canonical spawn-tree-v1 directory node.
type Tree struct {
	Entries []TreeEntry
}

// NewTree clones, sorts by raw bytewise Name, validates, and builds a Tree.
func NewTree(entries []TreeEntry) (*Tree, error) {
	cloned := make([]TreeEntry, len(entries))
	for i, e := range entries {
		e.Name = slices.Clone(e.Name)
		cloned[i] = e
	}
	slices.SortFunc(cloned, func(a, b TreeEntry) int {
		return bytes.Compare(a.Name, b.Name)
	})
	emptyRaw := EmptyTreeDigest().raw
	for i, e := range cloned {
		if err := validateTreeEntry(e, emptyRaw); err != nil {
			return nil, err
		}
		if i > 0 && bytes.Equal(cloned[i-1].Name, e.Name) {
			return nil, fmt.Errorf("%w: duplicate tree entry %q", ErrBadFormat, e.Name)
		}
	}
	return &Tree{Entries: cloned}, nil
}

// Encode serializes t in canonical spawn-tree-v1 format, verifying sorting and limits.
func (t *Tree) Encode() ([]byte, error) {
	if uint64(len(t.Entries)) > uint64(math.MaxUint32) {
		return nil, fmt.Errorf("%w: too many tree entries", ErrBadFormat)
	}
	emptyRaw := EmptyTreeDigest().raw
	total := len(treeMagic) + 4
	for i, e := range t.Entries {
		if err := validateTreeEntry(e, emptyRaw); err != nil {
			return nil, err
		}
		if i > 0 && bytes.Compare(t.Entries[i-1].Name, e.Name) >= 0 {
			return nil, fmt.Errorf("%w: tree entries must be strictly sorted", ErrBadFormat)
		}
		entryLen := 1 + 2 + len(e.Name) + sha256.Size + 8
		if total > math.MaxInt-entryLen {
			return nil, fmt.Errorf("%w: tree size overflow", ErrBadFormat)
		}
		total += entryLen
	}
	if total > ChunkMax {
		return nil, fmt.Errorf("%w: tree size %d exceeds %d", ErrTooLarge, total, ChunkMax)
	}

	out := make([]byte, 0, total)
	out = append(out, treeMagic...)
	out = binary.BigEndian.AppendUint32(out, uint32(len(t.Entries)))
	for _, e := range t.Entries {
		out = append(out, byte(e.Kind))
		out = binary.BigEndian.AppendUint16(out, uint16(len(e.Name)))
		out = append(out, e.Name...)
		out = append(out, e.ID[:]...)
		out = binary.BigEndian.AppendUint64(out, e.Size)
	}
	return out, nil
}

// DecodeTree strictly parses and validates a spawn-tree-v1 payload.
func DecodeTree(raw []byte) (*Tree, error) {
	if len(raw) > ChunkMax {
		return nil, fmt.Errorf("%w: tree size %d exceeds %d", ErrTooLarge, len(raw), ChunkMax)
	}
	if len(raw) < len(treeMagic)+4 || !bytes.HasPrefix(raw, []byte(treeMagic)) {
		return nil, fmt.Errorf("%w: invalid spawn-tree-v1 header", ErrBadFormat)
	}
	pos := len(treeMagic)
	count := binary.BigEndian.Uint32(raw[pos : pos+4])
	pos += 4

	// Each entry is at least 1 + 2 + 1 + 32 + 8 = 44 bytes.
	if uint64(count)*44 > uint64(len(raw)-pos) {
		return nil, fmt.Errorf("%w: truncated spawn-tree-v1 entries", ErrBadFormat)
	}
	entries := make([]TreeEntry, 0, int(count))
	emptyRaw := EmptyTreeDigest().raw
	for i := uint32(0); i < count; i++ {
		if pos+3 > len(raw) {
			return nil, fmt.Errorf("%w: truncated tree entry header", ErrBadFormat)
		}
		kind := TreeEntryKind(raw[pos])
		nameLen := int(binary.BigEndian.Uint16(raw[pos+1 : pos+3]))
		pos += 3
		if pos+nameLen+sha256.Size+8 > len(raw) {
			return nil, fmt.Errorf("%w: truncated tree entry body", ErrBadFormat)
		}
		name := slices.Clone(raw[pos : pos+nameLen])
		pos += nameLen
		var id [sha256.Size]byte
		copy(id[:], raw[pos:pos+sha256.Size])
		pos += sha256.Size
		size := binary.BigEndian.Uint64(raw[pos : pos+8])
		pos += 8

		entry := TreeEntry{Kind: kind, Name: name, ID: id, Size: size}
		if err := validateTreeEntry(entry, emptyRaw); err != nil {
			return nil, err
		}
		if i > 0 && bytes.Compare(entries[len(entries)-1].Name, entry.Name) >= 0 {
			return nil, fmt.Errorf("%w: tree entries not strictly sorted", ErrBadFormat)
		}
		entries = append(entries, entry)
	}
	if pos != len(raw) {
		return nil, fmt.Errorf("%w: trailing bytes in spawn-tree-v1", ErrBadFormat)
	}
	return &Tree{Entries: entries}, nil
}

// Snapshot is a canonical spawn-snapshot-v1 commit envelope.
type Snapshot struct {
	Tree       Digest
	Parents    []Digest
	CommitBody []byte
}

// Encode serializes sn in canonical spawn-snapshot-v1 format.
func (sn *Snapshot) Encode() ([]byte, error) {
	var buf bytes.Buffer
	buf.WriteString(snapshotMagic)
	buf.WriteString("tree ")
	buf.WriteString(sn.Tree.String())
	buf.WriteByte('\n')
	for _, p := range sn.Parents {
		buf.WriteString("parent ")
		buf.WriteString(p.String())
		buf.WriteByte('\n')
	}
	buf.WriteString("commit ")
	buf.WriteString(strconv.Itoa(len(sn.CommitBody)))
	buf.WriteByte('\n')
	buf.Write(sn.CommitBody)

	if buf.Len() > ChunkMax {
		return nil, fmt.Errorf("%w: snapshot size %d exceeds %d", ErrTooLarge, buf.Len(), ChunkMax)
	}
	return buf.Bytes(), nil
}

func parseStrictUint64(s string) (uint64, error) {
	if len(s) == 0 {
		return 0, fmt.Errorf("%w: empty decimal integer", ErrBadFormat)
	}
	if len(s) > 1 && s[0] == '0' {
		return 0, fmt.Errorf("%w: leading zero in %q", ErrBadFormat, s)
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return 0, fmt.Errorf("%w: invalid digit in %q", ErrBadFormat, s)
		}
	}
	v, err := strconv.ParseUint(s, 10, 64)
	if err != nil {
		return 0, fmt.Errorf("%w: %v", ErrBadFormat, err)
	}
	return v, nil
}

// DecodeSnapshot strictly parses a canonical spawn-snapshot-v1 commit envelope.
func DecodeSnapshot(raw []byte) (*Snapshot, error) {
	if len(raw) > ChunkMax {
		return nil, fmt.Errorf("%w: snapshot size %d exceeds %d", ErrTooLarge, len(raw), ChunkMax)
	}
	rest, ok := bytes.CutPrefix(raw, []byte(snapshotMagic))
	if !ok {
		return nil, fmt.Errorf("%w: missing spawn-snapshot-v1 header", ErrBadFormat)
	}

	line, after, found := bytes.Cut(rest, []byte{'\n'})
	if !found {
		return nil, fmt.Errorf("%w: missing tree line", ErrBadFormat)
	}
	treeStr, ok := strings.CutPrefix(string(line), "tree ")
	if !ok {
		return nil, fmt.Errorf("%w: expected tree line", ErrBadFormat)
	}
	treeDigest, err := ParseDigest(treeStr)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid snapshot tree digest: %v", ErrBadFormat, err)
	}
	rest = after

	var parents []Digest
	for {
		line, after, found := bytes.Cut(rest, []byte{'\n'})
		if !found {
			return nil, fmt.Errorf("%w: truncated snapshot header", ErrBadFormat)
		}
		if pStr, ok := strings.CutPrefix(string(line), "parent "); ok {
			pDigest, err := ParseDigest(pStr)
			if err != nil {
				return nil, fmt.Errorf("%w: invalid snapshot parent digest: %v", ErrBadFormat, err)
			}
			parents = append(parents, pDigest)
			rest = after
			continue
		}
		cLenStr, ok := strings.CutPrefix(string(line), "commit ")
		if !ok {
			return nil, fmt.Errorf("%w: expected parent or commit line", ErrBadFormat)
		}
		commitLen, err := parseStrictUint64(cLenStr)
		if err != nil {
			return nil, err
		}
		if uint64(len(after)) != commitLen {
			return nil, fmt.Errorf("%w: commit body length %d != declared %d", ErrBadFormat, len(after), commitLen)
		}
		return &Snapshot{
			Tree:       treeDigest,
			Parents:    parents,
			CommitBody: slices.Clone(after),
		}, nil
	}
}

// PutTree encodes and stores t under NSTree, returning its SHA-256 Digest.
func (s *Store) PutTree(t *Tree) (Digest, error) {
	raw, err := t.Encode()
	if err != nil {
		return Digest{}, err
	}
	return s.PutBytes(NSTree, raw)
}

// PutEmptyTree stores the canonical empty tree node under NSTree.
func (s *Store) PutEmptyTree() (Digest, error) {
	return s.PutTree(&Tree{})
}

// ReadTree reads, verifies, and decodes the canonical tree at digest d.
func (s *Store) ReadTree(d Digest) (*Tree, error) {
	raw, err := s.Read(d)
	if err != nil {
		return nil, err
	}
	return DecodeTree(raw)
}

// PutSnapshot encodes and stores sn under NSTree, returning its SHA-256 Digest.
func (s *Store) PutSnapshot(sn *Snapshot) (Digest, error) {
	raw, err := sn.Encode()
	if err != nil {
		return Digest{}, err
	}
	return s.PutBytes(NSTree, raw)
}

// ReadSnapshot reads, verifies, and decodes the canonical snapshot at digest d.
func (s *Store) ReadSnapshot(d Digest) (*Snapshot, error) {
	raw, err := s.Read(d)
	if err != nil {
		return nil, err
	}
	return DecodeSnapshot(raw)
}
