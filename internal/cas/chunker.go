package cas

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"io"
	"os"
	"sync"
)

const (
	// ChunkerFastCDCV1 identifies FastCDC v1 chunking in spawn-chunks-v1.
	ChunkerFastCDCV1 uint8 = 1

	// ChunkMin is the minimum chunk size (256 KiB) except the tail chunk.
	ChunkMin = 262_144
	// ChunkAvg is the FastCDC target average chunk size (1 MiB).
	ChunkAvg = 1_048_576
	// ChunkMax is the maximum single-object / chunk / metadata size (4 MiB).
	ChunkMax = 4_194_304

	fastCDCMaskS uint64 = 0xFFFF_FC00_0000_0000 // 22-bit mask
	fastCDCMaskL uint64 = 0xFFFF_C000_0000_0000 // 18-bit mask

	chunksMagic      = "spawn-chunks-v1\n"
	chunkHeaderBytes = len(chunksMagic) + sha256.Size + 8 + 1 + 4 // 61
	chunkEntryBytes  = sha256.Size + 4                            // 36
)

var (
	fastCDCGearOnce sync.Once
	fastCDCGear     [256]uint64
	streamBufPool   = sync.Pool{New: func() any { return new([64 << 10]byte) }}
)

// FastCDCGearTable returns the deterministic 256-entry FastCDC v1 gear table
// derived from SHA-256("spawn-fastcdc-v1" || byte)[0:8] big-endian uint64.
func FastCDCGearTable() *[256]uint64 {
	fastCDCGearOnce.Do(func() {
		var msg [17]byte
		copy(msg[:], "spawn-fastcdc-v1")
		for i := 0; i < 256; i++ {
			msg[16] = byte(i)
			sum := sha256.Sum256(msg[:])
			fastCDCGear[i] = binary.BigEndian.Uint64(sum[:8])
		}
	})
	return &fastCDCGear
}

// NextChunkLen finds the FastCDC v1 boundary length within buf (at most ChunkMax).
func NextChunkLen(buf []byte) int {
	if len(buf) <= ChunkMin {
		return len(buf)
	}
	limit := len(buf)
	if limit > ChunkMax {
		limit = ChunkMax
	}
	gear := FastCDCGearTable()
	var fp uint64
	for offset, b := range buf[ChunkMin:limit] {
		fp = (fp << 1) + gear[b]
		l := ChunkMin + offset + 1
		if l == ChunkMax {
			return ChunkMax
		}
		if l < ChunkAvg {
			if (fp & fastCDCMaskS) == 0 {
				return l
			}
		} else if (fp & fastCDCMaskL) == 0 {
			return l
		}
	}
	return limit
}

// ChunkRef references one content chunk inside a ChunkIndex.
type ChunkRef struct {
	ID  Digest
	Len uint32
}

// ChunkIndex represents the binary spawn-chunks-v1 index for blobs > ChunkMax.
type ChunkIndex struct {
	FileID   Digest
	FileSize uint64
	Chunker  uint8
	Chunks   []ChunkRef
}

// StoredBlob summarizes the result of Store.PutBlob.
type StoredBlob struct {
	Digest     Digest
	Size       uint64
	Chunked    bool
	ChunkCount int
}

// Encode serializes idx in canonical spawn-chunks-v1 binary format.
func (idx *ChunkIndex) Encode() ([]byte, error) {
	if idx.Chunker != ChunkerFastCDCV1 {
		return nil, fmt.Errorf("%w: unsupported chunker %d", ErrBadFormat, idx.Chunker)
	}
	if len(idx.Chunks) == 0 {
		return nil, fmt.Errorf("%w: empty chunk list", ErrBadFormat)
	}
	if uint64(len(idx.Chunks)) > uint64(^uint32(0)) {
		return nil, fmt.Errorf("%w: too many chunks", ErrBadFormat)
	}
	var sum uint64
	for _, c := range idx.Chunks {
		if c.Len == 0 || c.Len > ChunkMax {
			return nil, fmt.Errorf("%w: invalid chunk len %d", ErrBadFormat, c.Len)
		}
		if sum > ^uint64(0)-uint64(c.Len) {
			return nil, fmt.Errorf("%w: file_size overflow", ErrBadFormat)
		}
		sum += uint64(c.Len)
	}
	if sum != idx.FileSize {
		return nil, fmt.Errorf("%w: chunk lengths sum %d != file_size %d", ErrBadFormat, sum, idx.FileSize)
	}
	total64 := uint64(chunkHeaderBytes) + uint64(len(idx.Chunks))*uint64(chunkEntryBytes)
	if total64 > ChunkMax {
		return nil, fmt.Errorf("%w: chunk index size %d exceeds %d", ErrTooLarge, total64, ChunkMax)
	}

	out := make([]byte, 0, int(total64))
	out = append(out, chunksMagic...)
	out = append(out, idx.FileID.raw[:]...)
	out = binary.BigEndian.AppendUint64(out, idx.FileSize)
	out = append(out, idx.Chunker)
	out = binary.BigEndian.AppendUint32(out, uint32(len(idx.Chunks)))
	for _, c := range idx.Chunks {
		out = append(out, c.ID.raw[:]...)
		out = binary.BigEndian.AppendUint32(out, c.Len)
	}
	return out, nil
}

// DecodeChunkIndex parses and strictly validates a spawn-chunks-v1 payload.
func DecodeChunkIndex(raw []byte) (*ChunkIndex, error) {
	if len(raw) > ChunkMax {
		return nil, fmt.Errorf("%w: chunk index %d exceeds %d", ErrTooLarge, len(raw), ChunkMax)
	}
	if len(raw) < chunkHeaderBytes || !bytes.HasPrefix(raw, []byte(chunksMagic)) {
		return nil, fmt.Errorf("%w: invalid spawn-chunks-v1 header", ErrBadFormat)
	}
	pos := len(chunksMagic)
	var fileID Digest
	copy(fileID.raw[:], raw[pos:pos+sha256.Size])
	pos += sha256.Size
	fileSize := binary.BigEndian.Uint64(raw[pos : pos+8])
	pos += 8
	chunker := raw[pos]
	pos++
	if chunker != ChunkerFastCDCV1 {
		return nil, fmt.Errorf("%w: unsupported chunker %d", ErrBadFormat, chunker)
	}
	count := binary.BigEndian.Uint32(raw[pos : pos+4])
	pos += 4
	if count == 0 {
		return nil, fmt.Errorf("%w: chunk count must be > 0", ErrBadFormat)
	}
	rem := uint64(len(raw) - pos)
	if rem != uint64(count)*uint64(chunkEntryBytes) {
		return nil, fmt.Errorf("%w: chunk index length mismatch", ErrBadFormat)
	}

	chunks := make([]ChunkRef, int(count))
	var sum uint64
	for i := range chunks {
		copy(chunks[i].ID.raw[:], raw[pos:pos+sha256.Size])
		pos += sha256.Size
		clen := binary.BigEndian.Uint32(raw[pos : pos+4])
		pos += 4
		if clen == 0 || clen > ChunkMax {
			return nil, fmt.Errorf("%w: invalid chunk length %d", ErrBadFormat, clen)
		}
		if sum > ^uint64(0)-uint64(clen) {
			return nil, fmt.Errorf("%w: file_size overflow", ErrBadFormat)
		}
		sum += uint64(clen)
		chunks[i].Len = clen
	}
	if sum != fileSize {
		return nil, fmt.Errorf("%w: chunk lengths sum %d != file_size %d", ErrBadFormat, sum, fileSize)
	}
	return &ChunkIndex{
		FileID:   fileID,
		FileSize: fileSize,
		Chunker:  chunker,
		Chunks:   chunks,
	}, nil
}

// PutBlob stores r as a single object if len <= ChunkMax, or FastCDC-chunks it
// into objects/ plus a canonical spawn-chunks-v1 index under chunk-index/.
func (s *Store) PutBlob(namespace string, r io.Reader) (StoredBlob, error) {
	if s.readOnly {
		return StoredBlob{}, ErrReadOnly
	}
	if err := checkName("namespace", namespace); err != nil {
		return StoredBlob{}, err
	}
	buf := make([]byte, ChunkMax+1)
	n, err := io.ReadFull(r, buf)
	switch {
	case err == io.EOF || err == io.ErrUnexpectedEOF:
		d, perr := s.PutBytes(namespace, buf[:n])
		if perr != nil {
			return StoredBlob{}, perr
		}
		return StoredBlob{
			Digest:     d,
			Size:       uint64(n),
			Chunked:    false,
			ChunkCount: 1,
		}, nil
	case err != nil:
		return StoredBlob{}, err
	}

	// Strictly > ChunkMax: stream FastCDC v1 chunks.
	valid := n
	eof := false
	wholeHasher := sha256.New()
	var total uint64
	var chunks []ChunkRef

	for valid > 0 || !eof {
		if !eof && valid < ChunkMax {
			m, rerr := io.ReadFull(r, buf[valid:ChunkMax])
			valid += m
			switch {
			case rerr == nil:
			case rerr == io.EOF || rerr == io.ErrUnexpectedEOF:
				eof = true
			default:
				return StoredBlob{}, rerr
			}
		}
		if valid == 0 {
			break // eof with nothing left: never emit an empty chunk
		}
		lookahead := valid
		if lookahead > ChunkMax {
			lookahead = ChunkMax
		}
		cut := NextChunkLen(buf[:lookahead])
		chunk := buf[:cut]
		_, _ = wholeHasher.Write(chunk)
		chunkDigest := SHA256Of(chunk)
		if _, perr := s.putHashedBytes(namespace, chunk, chunkDigest); perr != nil {
			return StoredBlob{}, perr
		}
		chunks = append(chunks, ChunkRef{ID: chunkDigest, Len: uint32(cut)})
		total += uint64(cut)
		valid = copy(buf, buf[cut:valid])
	}

	var fileID Digest
	wholeHasher.Sum(fileID.raw[:0])
	idx := ChunkIndex{
		FileID:   fileID,
		FileSize: total,
		Chunker:  ChunkerFastCDCV1,
		Chunks:   chunks,
	}
	encoded, err := idx.Encode()
	if err != nil {
		return StoredBlob{}, err
	}
	if _, err := s.putChunkIndex(fileID, encoded); err != nil {
		return StoredBlob{}, err
	}
	if err := s.Touch(namespace, fileID); err != nil {
		return StoredBlob{}, err
	}
	return StoredBlob{
		Digest:     fileID,
		Size:       total,
		Chunked:    true,
		ChunkCount: len(chunks),
	}, nil
}

// ReadChunkIndex reads, decodes, and verifies the spawn-chunks-v1 index for fileID.
func (s *Store) ReadChunkIndex(fileID Digest) (*ChunkIndex, error) {
	f, size, err := s.openRootRegularSized("chunk-index", fileID.Algo(), fileID.Shard(), fileID.Hex())
	if err != nil {
		return nil, err
	}
	defer f.Close()
	if size > ChunkMax {
		return nil, fmt.Errorf("%w: chunk index %d exceeds %d", ErrTooLarge, size, ChunkMax)
	}
	raw, err := readAllSized(io.LimitReader(f, ChunkMax+1), size)
	if err != nil {
		return nil, err
	}
	if len(raw) > ChunkMax {
		return nil, fmt.Errorf("%w: chunk index %d exceeds %d", ErrTooLarge, len(raw), ChunkMax)
	}
	idx, err := DecodeChunkIndex(raw)
	if err != nil {
		return nil, err
	}
	if idx.FileID != fileID {
		return nil, fmt.Errorf("%w: index file_id %s != %s", ErrCorruptIndex, idx.FileID, fileID)
	}
	return idx, nil
}

// StreamBlob streams the verified content of blob d (single object or chunked) into w.
func (s *Store) StreamBlob(d Digest, w io.Writer) (uint64, error) {
	bp := streamBufPool.Get().(*[64 << 10]byte)
	defer streamBufPool.Put(bp)

	f, err := s.OpenObject(d)
	if err == nil {
		defer f.Close()
		h := sha256.New()
		n, err := io.CopyBuffer(io.MultiWriter(w, h), f, bp[:])
		if err != nil {
			return uint64(n), err
		}
		var got Digest
		h.Sum(got.raw[:0])
		if got != d {
			if !s.readOnly {
				s.removeObject(d)
			}
			return uint64(n), fmt.Errorf("%w: want %s, got %s", ErrMismatch, d, got)
		}
		return uint64(n), nil
	}
	if !os.IsNotExist(err) {
		return 0, err
	}

	idx, err := s.ReadChunkIndex(d)
	if err != nil {
		return 0, err
	}
	h := sha256.New()
	chunkHasher := sha256.New()
	mw := io.MultiWriter(w, chunkHasher, h)
	var written uint64
	for _, c := range idx.Chunks {
		cf, err := s.OpenObject(c.ID)
		if err != nil {
			return written, err
		}
		chunkHasher.Reset()
		n, cerr := io.CopyBuffer(mw, cf, bp[:])
		_ = cf.Close()
		if cerr != nil {
			return written + uint64(n), cerr
		}
		var gotChunk Digest
		chunkHasher.Sum(gotChunk.raw[:0])
		if gotChunk != c.ID {
			if !s.readOnly {
				s.removeObject(c.ID)
			}
			return written + uint64(n), fmt.Errorf("%w: want %s, got %s", ErrMismatch, c.ID, gotChunk)
		}
		if uint64(n) != uint64(c.Len) {
			return written + uint64(n), fmt.Errorf("%w: chunk %s len %d != index len %d", ErrCorruptIndex, c.ID, n, c.Len)
		}
		written += uint64(n)
	}
	var got Digest
	h.Sum(got.raw[:0])
	if written != idx.FileSize || got != d {
		return written, fmt.Errorf("%w: reconstructed %s (%d bytes) != %s (%d bytes)", ErrCorruptIndex, got, written, d, idx.FileSize)
	}
	return written, nil
}

// ReadBlob reads and verifies the full bytes of blob d (single object or chunked).
func (s *Store) ReadBlob(d Digest) ([]byte, error) {
	var buf bytes.Buffer
	if _, err := s.StreamBlob(d, &buf); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}
