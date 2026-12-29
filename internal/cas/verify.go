package cas

import (
	"crypto/sha256"
	"fmt"
	"io"
	"os"
	"path/filepath"
)

// VerifyFailure describes a single integrity or layout anomaly detected during
// strictly read-only CAS verification.
type VerifyFailure struct {
	Kind   string `json:"kind"`
	Path   string `json:"path"`
	Digest string `json:"digest,omitempty"`
	Error  string `json:"error"`
}

// VerifyReport summarizes the strictly read-only verification of one digest or
// the entire CAS store. Corrupt files are never modified or deleted.
type VerifyReport struct {
	Path                string          `json:"path"`
	Mode                string          `json:"mode"`
	Digest              string          `json:"digest,omitempty"`
	OK                  bool            `json:"ok"`
	ObjectsChecked      int             `json:"objects_checked"`
	ChunkIndexesChecked int             `json:"chunk_indexes_checked"`
	Failures            []VerifyFailure `json:"failures,omitempty"`
}

// VerifyChunkIndex strictly verifies the spawn-chunks-v1 index for fileID, all
// referenced chunks in objects/, their byte lengths, and the reconstructed
// whole-file SHA-256 without modifying or deleting any file on mismatch.
func (s *Store) VerifyChunkIndex(fileID Digest) error {
	idx, err := s.ReadChunkIndex(fileID)
	if err != nil {
		return err
	}
	return s.verifyIndexedChunks(idx)
}

// PutChunkIndex verifies the decoded index and its complete file before
// publishing it under fileID. Its chunks must already be present.
func (s *Store) PutChunkIndex(fileID Digest, encoded []byte) error {
	idx, err := DecodeChunkIndex(encoded)
	if err != nil {
		return err
	}
	if idx.FileID != fileID || idx.FileSize <= ChunkMax {
		return fmt.Errorf("%w: index for %s has file_id %s and size %d", ErrCorruptIndex, fileID, idx.FileID, idx.FileSize)
	}
	if err := s.verifyIndexedChunks(idx); err != nil {
		return err
	}
	if _, err := s.putChunkIndex(fileID, encoded); err != nil {
		return err
	}
	return s.Touch(NSBlob, fileID)
}

func (s *Store) verifyIndexedChunks(idx *ChunkIndex) error {
	bp := streamBufPool.Get().(*[64 << 10]byte)
	defer streamBufPool.Put(bp)
	wholeHasher := sha256.New()
	chunkHasher := sha256.New()
	mw := io.MultiWriter(chunkHasher, wholeHasher)
	var total uint64
	for _, c := range idx.Chunks {
		f, err := s.OpenObject(c.ID)
		if err != nil {
			return fmt.Errorf("chunk %s: %w", c.ID, err)
		}
		chunkHasher.Reset()
		n, cerr := io.CopyBuffer(mw, f, bp[:])
		_ = f.Close()
		if cerr != nil {
			return fmt.Errorf("chunk %s: %w", c.ID, cerr)
		}
		var gotChunk Digest
		chunkHasher.Sum(gotChunk.raw[:0])
		if gotChunk != c.ID {
			return fmt.Errorf("%w: chunk want %s, got %s", ErrMismatch, c.ID, gotChunk)
		}
		if uint64(n) != uint64(c.Len) {
			return fmt.Errorf("%w: chunk %s len %d != index len %d", ErrCorruptIndex, c.ID, n, c.Len)
		}
		total += uint64(n)
	}
	var gotWhole Digest
	wholeHasher.Sum(gotWhole.raw[:0])
	if total != idx.FileSize || gotWhole != idx.FileID {
		return fmt.Errorf("%w: reconstructed %s (%d bytes) != %s (%d bytes)", ErrCorruptIndex, gotWhole, total, idx.FileID, idx.FileSize)
	}
	return nil
}

// VerifyDigest strictly verifies object and/or chunk-index integrity for d
// without creating, modifying, or deleting any file.
func (s *Store) VerifyDigest(d Digest) VerifyReport {
	rep := VerifyReport{
		Path:   s.root,
		Mode:   "digest",
		Digest: d.String(),
	}
	found := false

	objPath := s.ObjectPath(d)
	switch _, err := os.Lstat(objPath); {
	case err == nil:
		found = true
		rep.ObjectsChecked++
		if verr := s.Verify(d); verr != nil {
			rep.Failures = append(rep.Failures, VerifyFailure{
				Kind:   "object",
				Path:   objPath,
				Digest: d.String(),
				Error:  verr.Error(),
			})
		}
	case !os.IsNotExist(err):
		found = true
		rep.Failures = append(rep.Failures, VerifyFailure{
			Kind:   "object",
			Path:   objPath,
			Digest: d.String(),
			Error:  err.Error(),
		})
	}

	idxPath := s.ChunkIndexPath(d)
	switch _, err := os.Lstat(idxPath); {
	case err == nil:
		found = true
		rep.ChunkIndexesChecked++
		if verr := s.VerifyChunkIndex(d); verr != nil {
			rep.Failures = append(rep.Failures, VerifyFailure{
				Kind:   "chunk-index",
				Path:   idxPath,
				Digest: d.String(),
				Error:  verr.Error(),
			})
		}
	case !os.IsNotExist(err):
		found = true
		rep.Failures = append(rep.Failures, VerifyFailure{
			Kind:   "chunk-index",
			Path:   idxPath,
			Digest: d.String(),
			Error:  err.Error(),
		})
	}

	if !found {
		rep.Failures = append(rep.Failures, VerifyFailure{
			Kind:   "blob",
			Path:   objPath,
			Digest: d.String(),
			Error:  "digest not found in objects/ or chunk-index/",
		})
	}
	rep.OK = len(rep.Failures) == 0
	return rep
}

// VerifyAll strictly verifies every entry under objects/ and chunk-index/
// without modifying or deleting any file on corruption.
func (s *Store) VerifyAll() VerifyReport {
	rep := VerifyReport{
		Path: s.root,
		Mode: "all",
	}
	s.verifyBucket(&rep, s.ObjectsDir(), "object", func(d Digest) error {
		rep.ObjectsChecked++
		return s.Verify(d)
	})
	s.verifyBucket(&rep, s.ChunkIndexDir(), "chunk-index", func(d Digest) error {
		rep.ChunkIndexesChecked++
		return s.VerifyChunkIndex(d)
	})
	rep.OK = len(rep.Failures) == 0
	return rep
}

func (s *Store) verifyBucket(rep *VerifyReport, bucketDir, kind string, checkFn func(Digest) error) {
	fi, err := os.Lstat(bucketDir)
	if err != nil {
		if os.IsNotExist(err) {
			rep.Failures = append(rep.Failures, VerifyFailure{
				Kind:  kind + "-dir",
				Path:  bucketDir,
				Error: "missing directory",
			})
		} else {
			rep.Failures = append(rep.Failures, VerifyFailure{
				Kind:  kind + "-dir",
				Path:  bucketDir,
				Error: err.Error(),
			})
		}
		return
	}
	if fi.Mode()&os.ModeSymlink != 0 || !fi.IsDir() {
		rep.Failures = append(rep.Failures, VerifyFailure{
			Kind:  kind + "-dir",
			Path:  bucketDir,
			Error: fmt.Sprintf("%s: %s", ErrNotPlain, bucketDir),
		})
		return
	}

	algoEntries, err := os.ReadDir(bucketDir)
	if err != nil {
		rep.Failures = append(rep.Failures, VerifyFailure{
			Kind:  kind + "-dir",
			Path:  bucketDir,
			Error: err.Error(),
		})
		return
	}
	for _, ae := range algoEntries {
		p := filepath.Join(bucketDir, ae.Name())
		if ae.Name() != "sha256" {
			rep.Failures = append(rep.Failures, VerifyFailure{
				Kind:  kind + "-dir",
				Path:  p,
				Error: fmt.Sprintf("unexpected algorithm entry %q", ae.Name()),
			})
			continue
		}
		if ae.Type()&os.ModeSymlink != 0 || !ae.IsDir() {
			rep.Failures = append(rep.Failures, VerifyFailure{
				Kind:  kind + "-dir",
				Path:  p,
				Error: fmt.Sprintf("%s: %s", ErrNotPlain, p),
			})
			continue
		}
		shards, err := os.ReadDir(p)
		if err != nil {
			rep.Failures = append(rep.Failures, VerifyFailure{
				Kind:  kind + "-dir",
				Path:  p,
				Error: err.Error(),
			})
			continue
		}
		for _, sh := range shards {
			shardPath := filepath.Join(p, sh.Name())
			if sh.Type()&os.ModeSymlink != 0 || !sh.IsDir() {
				rep.Failures = append(rep.Failures, VerifyFailure{
					Kind:  kind + "-shard",
					Path:  shardPath,
					Error: fmt.Sprintf("%s: non-plain shard entry", ErrNotPlain),
				})
				continue
			}
			items, err := os.ReadDir(shardPath)
			if err != nil {
				rep.Failures = append(rep.Failures, VerifyFailure{
					Kind:  kind + "-shard",
					Path:  shardPath,
					Error: err.Error(),
				})
				continue
			}
			for _, item := range items {
				itemPath := filepath.Join(shardPath, item.Name())
				if item.Type()&os.ModeSymlink != 0 || !item.Type().IsRegular() {
					rep.Failures = append(rep.Failures, VerifyFailure{
						Kind:  kind,
						Path:  itemPath,
						Error: fmt.Sprintf("%s: %s", ErrNotPlain, itemPath),
					})
					continue
				}
				d, derr := ParseDigest(sha256Prefix + item.Name())
				if derr != nil {
					rep.Failures = append(rep.Failures, VerifyFailure{
						Kind:  kind,
						Path:  itemPath,
						Error: derr.Error(),
					})
					continue
				}
				if d.Shard() != sh.Name() {
					rep.Failures = append(rep.Failures, VerifyFailure{
						Kind:   kind,
						Path:   itemPath,
						Digest: d.String(),
						Error:  fmt.Sprintf("shard mismatch: path shard %q != %q", sh.Name(), d.Shard()),
					})
					continue
				}
				if verr := checkFn(d); verr != nil {
					rep.Failures = append(rep.Failures, VerifyFailure{
						Kind:   kind,
						Path:   itemPath,
						Digest: d.String(),
						Error:  verr.Error(),
					})
				}
			}
		}
	}
}
