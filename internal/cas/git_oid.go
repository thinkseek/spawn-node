package cas

import (
	"bytes"
	"crypto/sha1"
	"encoding/hex"
	"fmt"
	"slices"
	"strconv"
)

const (
	// GitPointerThreshold (100 MiB) is the inclusive raw-size cutoff above which
	// projected Git blobs emit deterministic spawn-pointer-v1 objects.
	GitPointerThreshold uint64 = 100 * 1024 * 1024

	pointerMagic = "spawn-pointer-v1\n"
)

// GitOid is a 20-byte SHA-1 Git object identifier formatted as 40 lowercase hex chars.
type GitOid [sha1.Size]byte

// Hex returns the 40-character lowercase hex SHA-1 digest.
func (o GitOid) Hex() string { return hex.EncodeToString(o[:]) }

// GitOidCache memoizes tree and blob Git OID projections with strict domain separation.
type GitOidCache struct {
	Trees map[Digest]GitOid
	Blobs map[Digest]GitOid
}

// NewGitOidCache allocates an empty domain-separated GitOidCache.
func NewGitOidCache() *GitOidCache {
	return &GitOidCache{
		Trees: make(map[Digest]GitOid),
		Blobs: make(map[Digest]GitOid),
	}
}

// GitPointerBytes returns the canonical spawn-pointer-v1 payload for blobs
// larger than GitPointerThreshold.
func GitPointerBytes(d Digest, size uint64) []byte {
	return []byte(pointerMagic + d.String() + "\nsize " + strconv.FormatUint(size, 10) + "\n")
}

// GitBlobOIDOfBytes returns the Git SHA-1 blob OID of raw data.
func GitBlobOIDOfBytes(data []byte) GitOid {
	h := sha1.New()
	_, _ = h.Write([]byte("blob " + strconv.Itoa(len(data)) + "\x00"))
	_, _ = h.Write(data)
	var out GitOid
	h.Sum(out[:0])
	return out
}

// ProjectBlobOID returns the deterministic 40-hex Git SHA-1 OID for CAS blob d of byte size.
// Blobs strictly larger than GitPointerThreshold project via spawn-pointer-v1 without reading data.
func (s *Store) ProjectBlobOID(d Digest, size uint64, cache *GitOidCache) (GitOid, error) {
	if size > GitPointerThreshold {
		return GitBlobOIDOfBytes(GitPointerBytes(d, size)), nil
	}
	if cache != nil && cache.Blobs != nil {
		if oid, ok := cache.Blobs[d]; ok {
			return oid, nil
		}
	}
	h := sha1.New()
	_, _ = h.Write([]byte("blob " + strconv.FormatUint(size, 10) + "\x00"))
	n, err := s.StreamBlob(d, h)
	if err != nil {
		return GitOid{}, err
	}
	if n != size {
		return GitOid{}, fmt.Errorf("%w: blob %s byte size %d != tree entry size %d", ErrCorruptIndex, d, n, size)
	}
	var out GitOid
	h.Sum(out[:0])
	if cache != nil {
		if cache.Blobs == nil {
			cache.Blobs = make(map[Digest]GitOid)
		}
		cache.Blobs[d] = out
	}
	return out, nil
}

func gitTreeEntryCompare(a, b TreeEntry) int {
	la := len(a.Name)
	lb := len(b.Name)
	minLen := la
	if lb < minLen {
		minLen = lb
	}
	for i := 0; i < minLen; i++ {
		if a.Name[i] != b.Name[i] {
			if a.Name[i] < b.Name[i] {
				return -1
			}
			return 1
		}
	}
	var ca, cb int
	if la > minLen {
		ca = int(a.Name[minLen])
	} else if a.Kind == TreeEntryDir {
		ca = '/'
	} else {
		ca = -1
	}
	if lb > minLen {
		cb = int(b.Name[minLen])
	} else if b.Kind == TreeEntryDir {
		cb = '/'
	} else {
		cb = -1
	}
	if ca < cb {
		return -1
	}
	if ca > cb {
		return 1
	}
	// Tie-breaker if one extends further beyond '/'? Cannot happen with unique names,
	// since a Dir has length minLen and another unique entry with same prefix has length > minLen.
	if la < lb {
		return -1
	}
	if la > lb {
		return 1
	}
	return 0
}

// ProjectTreeOID projects a canonical spawn-tree-v1 DAG to its exact SHA-1 Git tree OID.
func (s *Store) ProjectTreeOID(treeDigest Digest, cache *GitOidCache) (GitOid, error) {
	if cache != nil && cache.Trees != nil {
		if oid, ok := cache.Trees[treeDigest]; ok {
			return oid, nil
		}
	}
	tree, err := s.ReadTree(treeDigest)
	if err != nil {
		return GitOid{}, err
	}
	entries := slices.Clone(tree.Entries)
	slices.SortFunc(entries, gitTreeEntryCompare)

	var body bytes.Buffer
	for _, entry := range entries {
		mode, err := entry.Kind.GitMode()
		if err != nil {
			return GitOid{}, err
		}
		var oid GitOid
		switch entry.Kind {
		case TreeEntryDir:
			oid, err = s.ProjectTreeOID(FromRawSHA256(entry.ID), cache)
			if err != nil {
				return GitOid{}, err
			}
		case TreeEntryFile, TreeEntryExecutable, TreeEntrySymlink:
			oid, err = s.ProjectBlobOID(FromRawSHA256(entry.ID), entry.Size, cache)
			if err != nil {
				return GitOid{}, err
			}
		case TreeEntryGitlink:
			if entry.Size != sha1.Size {
				return GitOid{}, fmt.Errorf("%w: cannot project %d-byte gitlink into 20-byte SHA-1 Git tree", ErrBadGitOid, entry.Size)
			}
			copy(oid[:], entry.ID[:sha1.Size])
		}
		body.WriteString(mode)
		body.WriteByte(' ')
		body.Write(entry.Name)
		body.WriteByte(0)
		body.Write(oid[:])
	}

	h := sha1.New()
	_, _ = h.Write([]byte("tree " + strconv.Itoa(body.Len()) + "\x00"))
	_, _ = h.Write(body.Bytes())
	var out GitOid
	h.Sum(out[:0])
	if cache != nil {
		if cache.Trees == nil {
			cache.Trees = make(map[Digest]GitOid)
		}
		cache.Trees[treeDigest] = out
	}
	return out, nil
}
