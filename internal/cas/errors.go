// Package cas implements the frozen d6-cas-v1 content-addressed storage
// engine using only the Go standard library: SHA-256 object and chunk-index
// storage, FastCDC v1 content-defined chunking, canonical Merkle trees and
// snapshots, and deterministic Git OID projection.
package cas

import "errors"

var (
	// ErrBadDigest reports a malformed or non-SHA-256 digest string.
	ErrBadDigest = errors.New("cas: invalid sha256 digest")
	// ErrBadName reports an invalid pin name, namespace, or path component.
	ErrBadName = errors.New("cas: invalid name")
	// ErrNotCas reports a non-empty directory missing a valid .spawn-cas marker.
	ErrNotCas = errors.New("cas: not a spawn-cas root")
	// ErrNotPlain reports a symlink or non-regular/non-directory filesystem entry.
	ErrNotPlain = errors.New("cas: symlink or non-plain filesystem entry refused")
	// ErrMismatch reports a content SHA-256 verification failure against an address.
	ErrMismatch = errors.New("cas: content digest mismatch")
	// ErrBadFormat reports a malformed spawn-chunks-v1, spawn-tree-v1,
	// spawn-snapshot-v1, or spawn-pointer-v1 payload.
	ErrBadFormat = errors.New("cas: malformed CAS object format")
	// ErrTooLarge reports a metadata object exceeding the 4 MiB write-side cap.
	ErrTooLarge = errors.New("cas: object exceeds 4 MiB limit")
	// ErrBadGitOid reports an invalid Git OID or unprojectable entry (e.g. 32-byte gitlink).
	ErrBadGitOid = errors.New("cas: invalid Git OID projection")
	// ErrCorruptIndex reports a chunk index whose digests or byte totals disagree.
	ErrCorruptIndex = errors.New("cas: corrupt chunk index")
	// ErrReadOnly reports an attempted mutation on a read-only Store handle.
	ErrReadOnly = errors.New("cas: store opened read-only")
	// ErrSymlinkEscape reports a materialized symlink whose target escapes or loops outside dest.
	ErrSymlinkEscape = errors.New("cas: symlink target escapes destination root")
	// ErrDestNotEmpty reports a non-empty materialization destination directory.
	ErrDestNotEmpty = errors.New("cas: destination directory is not empty")
)
