package proto

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strconv"
	"strings"
)

// spawn-cas-batch-v1 (SCB1) is the batched CAS sync wire contract shared
// byte-for-byte with spawn-node-gateway Track 2B (thinkseek/spawn-node-gateway).
// The magic is the 8 bytes "SCB1" followed by the protocol version encoded
// as three zero bytes and one 0x01 byte; every integer is big-endian.
const (
	CASBatchGetPath = "/node/v1/cas/batch-get"
	CASBatchPutPath = "/node/v1/cas/batch-put"

	// MaxCASBatchObjects bounds the entry count of one SCB1 batch.
	MaxCASBatchObjects = 256
	// MaxCASBatchPayload bounds the sum of object payload bytes in one batch.
	MaxCASBatchPayload = 16 * 1024 * 1024
	// MaxCASBatchBody is the whole framed body cap (payload plus framing and
	// the 64 KiB headroom the gateway allows for headers/framing).
	MaxCASBatchBody = MaxCASBatchPayload + 64*1024
	// MaxCASBatchGetBody bounds the signed strict-JSON batch-get request.
	MaxCASBatchGetBody = 256 * 1024

	// CASBatchClientPutPayload is the node's self-imposed per-PUT payload
	// budget. At most CASBatchParallelRequests batches are in flight per
	// sync stage, so four 8 MiB PUTs stay well under the gateway's 16 MiB
	// per-request cap. Every CAS object is at most MaxCASObjectBytes
	// (4 MiB), so the budget always admits whole objects and never splits
	// one across batches.
	CASBatchClientPutPayload = 8 * 1024 * 1024
	// CASBatchParallelRequests is the maximum number of batch HTTP requests
	// the client has in flight per wave.
	CASBatchParallelRequests = 4
)

// batch-get response status bytes.
const (
	// CASBatchStatusNotFound means the gateway holds no object for digest.
	CASBatchStatusNotFound byte = 0
	// CASBatchStatusFound carries the object payload.
	CASBatchStatusFound byte = 1
	// CASBatchStatusTruncatedRetry asks the client to retry this digest in
	// a follow-up batch (the gateway's per-response payload budget cut it).
	CASBatchStatusTruncatedRetry byte = 2
)

// batch-put entry kind tags. These numeric tags are the shared wire enum;
// the single-object routes instead use the string CASObjectKind query
// grammar ("chunk", "chunk_index", "tree", "snapshot").
const (
	CASBatchKindBlob       byte = 1
	CASBatchKindChunk      byte = 2
	CASBatchKindChunkIndex byte = 3
	CASBatchKindTree       byte = 4
	CASBatchKindSnapshot   byte = 5
	CASBatchKindCommit     byte = 6
)

// casBatchMagic is the exact 8-byte SCB1 magic: "SCB1" + u32 version 1.
var casBatchMagic = [8]byte{'S', 'C', 'B', '1', 0x00, 0x00, 0x00, 0x01}

// CASBatchGetRequest is the signed strict-JSON body of
// POST /node/v1/cas/batch-get. The lease rides in the JSON body (the route
// target has no query string).
type CASBatchGetRequest struct {
	V          uint64   `json:"v"`
	JobID      string   `json:"job_id"`
	LeaseEpoch uint64   `json:"lease_epoch"`
	Digests    []string `json:"digests"`
}

// Validate applies the route's field contract: protocol version, lease,
// 1..=256 canonical sha256 digests. The serialized body size is enforced by
// CapFor(POST, CASBatchGetPath) -> MaxCASBatchGetBody during signing and by
// the gateway's CheckRequest.
func (r CASBatchGetRequest) Validate() error {
	if r.V != CASProtocolVersion {
		return fmt.Errorf("cas batch-get: unsupported protocol version %d", r.V)
	}
	if err := validateCASLease(JobEpoch{JobID: r.JobID, LeaseEpoch: r.LeaseEpoch}); err != nil {
		return err
	}
	if len(r.Digests) < 1 || len(r.Digests) > MaxCASBatchObjects {
		return fmt.Errorf("cas batch-get: want 1..%d digests, got %d", MaxCASBatchObjects, len(r.Digests))
	}
	for i, d := range r.Digests {
		if !validCASDigest(d) {
			return fmt.Errorf("cas batch-get: digest[%d] %q is not canonical sha256 hex", i, d)
		}
	}
	return nil
}

// MarshalBody validates and encodes the strict JSON request body.
func (r CASBatchGetRequest) MarshalBody() ([]byte, error) {
	if err := r.Validate(); err != nil {
		return nil, err
	}
	return json.Marshal(r)
}

// CASBatchPutResponse is the signed JSON acknowledgement of
// PUT /node/v1/cas/batch-put. Counts are aggregate over the batch.
type CASBatchPutResponse struct {
	V            uint64 `json:"v"`
	Stored       uint64 `json:"stored"`
	Deduped      uint64 `json:"deduped"`
	Bytes        uint64 `json:"bytes"`
	ServerTimeMs uint64 `json:"server_time_ms"`
}

// Validate checks the protocol version. The Ed25519 response signature is
// verified by the transport client like every other signed answer.
func (r CASBatchPutResponse) Validate() error {
	if r.V != CASProtocolVersion {
		return fmt.Errorf("cas batch-put response: unsupported protocol version %d", r.V)
	}
	return nil
}

// CASBatchPutTarget builds the exact signed target for the batch-put route:
// CASBatchPutPath plus "?job_id=<id>&lease_epoch=<n>" with one '&' and no
// kind parameter (the kind lives in each framed entry).
func CASBatchPutTarget(lease JobEpoch) (string, error) {
	if err := validateCASLease(lease); err != nil {
		return "", err
	}
	target := CASBatchPutPath + "?job_id=" + lease.JobID +
		"&lease_epoch=" + strconv.FormatUint(lease.LeaseEpoch, 10)
	if err := ValidateTarget(target); err != nil {
		return "", err
	}
	if !validCASBatchPutQuery(strings.TrimPrefix(target, CASBatchPutPath+"?")) {
		return "", errors.New("cas batch-put: generated query failed its grammar")
	}
	return target, nil
}

// validCASBatchPutQuery checks the exact batch-put query grammar: exactly
// job_id and lease_epoch, each once, one '&', no kind.
func validCASBatchPutQuery(query string) bool {
	params, err := url.ParseQuery(query)
	if err != nil {
		return false
	}
	job, hasJob := params["job_id"]
	epoch, hasEpoch := params["lease_epoch"]
	if !hasJob || !hasEpoch || len(params) != 2 || strings.Count(query, "&") != 1 {
		return false
	}
	if len(job) != 1 || !ValidJobID(job[0]) || len(epoch) != 1 {
		return false
	}
	n, err := ParseDecimal(epoch[0])
	return err == nil && n != 0
}

// CASBatchKindFor maps the node's string CASObjectKind vocabulary to the
// numeric SCB1 batch-put tag. CASChunk deliberately covers both ordinary
// single-object file blobs and FastCDC chunks (see the CASObjectKind doc
// comment), so both map to tag Chunk (2); chunk indexes, trees and snapshots
// map to their matching tags.
func CASBatchKindFor(kind CASObjectKind) (byte, error) {
	switch kind {
	case CASChunk:
		return CASBatchKindChunk, nil
	case CASChunkIndex:
		return CASBatchKindChunkIndex, nil
	case CASTree:
		return CASBatchKindTree, nil
	case CASSnapshot:
		return CASBatchKindSnapshot, nil
	default:
		return 0, fmt.Errorf("cas batch-put: unsupported object kind %q", kind)
	}
}

func validCASBatchKind(tag byte) bool {
	switch tag {
	case CASBatchKindBlob, CASBatchKindChunk, CASBatchKindChunkIndex,
		CASBatchKindTree, CASBatchKindSnapshot, CASBatchKindCommit:
		return true
	}
	return false
}

// CASBatchRawDigest decodes a canonical "sha256:<64 lowercase hex>" digest
// into its raw 32 bytes.
func CASBatchRawDigest(digest string) ([32]byte, error) {
	var raw [32]byte
	hexText, ok := strings.CutPrefix(digest, "sha256:")
	if !ok || !IsLowerHex(hexText, 64) {
		return raw, fmt.Errorf("cas batch: invalid digest %q", digest)
	}
	if _, err := hex.Decode(raw[:], []byte(hexText)); err != nil {
		return raw, fmt.Errorf("cas batch: invalid digest %q: %w", digest, err)
	}
	return raw, nil
}

// CASBatchPutEntry is one framed batch-put object. Digest is the raw
// 32-byte address carried on the wire; for chunk-index objects it is the
// named FileID (the whole-file content digest), exactly as the
// single-object /cas/objects/<digest>?kind=chunk_index route addresses it.
type CASBatchPutEntry struct {
	Digest [32]byte
	Kind   byte
	Data   []byte
}

// CASBatchGetEntry is one decoded batch-get response entry. Data is the
// payload for Status == CASBatchStatusFound and nil otherwise.
type CASBatchGetEntry struct {
	Digest [32]byte
	Status byte
	Data   []byte
}

// EncodeCASBatchPut serializes a batch-put request body:
// magic + u32 count + count * ([32B digest][1B kind][u32 BE len][payload]).
// It enforces 1..=256 entries, each payload <= MaxCASObjectBytes and the
// aggregate payload <= MaxCASBatchPayload / body cap.
func EncodeCASBatchPut(entries []CASBatchPutEntry) ([]byte, error) {
	if len(entries) < 1 {
		return nil, errors.New("cas batch-put: count must be at least 1")
	}
	if len(entries) > MaxCASBatchObjects {
		return nil, fmt.Errorf("cas batch-put: count %d exceeds %d", len(entries), MaxCASBatchObjects)
	}
	payloadTotal := 0
	for i, e := range entries {
		if !validCASBatchKind(e.Kind) {
			return nil, fmt.Errorf("cas batch-put entry %d: invalid kind tag %d", i, e.Kind)
		}
		if len(e.Data) > MaxCASObjectBytes {
			return nil, fmt.Errorf("cas batch-put entry %d: payload %d exceeds %d", i, len(e.Data), MaxCASObjectBytes)
		}
		payloadTotal += len(e.Data)
	}
	if payloadTotal > MaxCASBatchPayload {
		return nil, fmt.Errorf("cas batch-put: aggregate payload %d exceeds %d", payloadTotal, MaxCASBatchPayload)
	}
	body := make([]byte, 0, 12+len(entries)*37+payloadTotal)
	body = append(body, casBatchMagic[:]...)
	var u32 [4]byte
	binary.BigEndian.PutUint32(u32[:], uint32(len(entries)))
	body = append(body, u32[:]...)
	for _, e := range entries {
		body = append(body, e.Digest[:]...)
		body = append(body, e.Kind)
		binary.BigEndian.PutUint32(u32[:], uint32(len(e.Data)))
		body = append(body, u32[:]...)
		body = append(body, e.Data...)
	}
	if len(body) > MaxCASBatchBody {
		return nil, fmt.Errorf("cas batch-put: body %d exceeds %d", len(body), MaxCASBatchBody)
	}
	return body, nil
}

// DecodeCASBatchPut strictly parses a batch-put request body. It is used by
// in-repo test doubles and round-trip tests; the production gateway decodes
// the same layout in Rust.
func DecodeCASBatchPut(body []byte) ([]CASBatchPutEntry, error) {
	if len(body) < 12 {
		return nil, errors.New("cas batch-put: body too short for magic and count")
	}
	if !bytes.Equal(body[:8], casBatchMagic[:]) {
		return nil, errors.New("cas batch-put: bad SCB1 magic")
	}
	count := int(binary.BigEndian.Uint32(body[8:12]))
	if count < 1 || count > MaxCASBatchObjects {
		return nil, fmt.Errorf("cas batch-put: count %d out of 1..%d", count, MaxCASBatchObjects)
	}
	entries := make([]CASBatchPutEntry, 0, count)
	pos := 12
	payloadTotal := 0
	for i := 0; i < count; i++ {
		if pos+37 > len(body) {
			return nil, fmt.Errorf("cas batch-put entry %d: truncated framing", i)
		}
		var d [32]byte
		copy(d[:], body[pos:pos+32])
		pos += 32
		kind := body[pos]
		pos++
		n := int(binary.BigEndian.Uint32(body[pos : pos+4]))
		pos += 4
		if !validCASBatchKind(kind) {
			return nil, fmt.Errorf("cas batch-put entry %d: invalid kind tag %d", i, kind)
		}
		if n > MaxCASObjectBytes {
			return nil, fmt.Errorf("cas batch-put entry %d: payload_len %d exceeds %d", i, n, MaxCASObjectBytes)
		}
		if pos+n > len(body) {
			return nil, fmt.Errorf("cas batch-put entry %d: truncated payload", i)
		}
		payloadTotal += n
		if payloadTotal > MaxCASBatchPayload {
			return nil, fmt.Errorf("cas batch-put: aggregate payload exceeds %d", MaxCASBatchPayload)
		}
		entries = append(entries, CASBatchPutEntry{Digest: d, Kind: kind, Data: body[pos : pos+n]})
		pos += n
	}
	if pos != len(body) {
		return nil, fmt.Errorf("cas batch-put: %d trailing bytes", len(body)-pos)
	}
	return entries, nil
}

// EncodeCASBatchGetResponse serializes a batch-get response in request
// order. The caller supplies one entry per requested digest; the count is
// taken from len(entries).
func EncodeCASBatchGetResponse(entries []CASBatchGetEntry) ([]byte, error) {
	if len(entries) < 1 || len(entries) > MaxCASBatchObjects {
		return nil, fmt.Errorf("cas batch-get response: count %d out of 1..%d", len(entries), MaxCASBatchObjects)
	}
	payloadTotal := 0
	for i, e := range entries {
		switch e.Status {
		case CASBatchStatusFound:
			if len(e.Data) > MaxCASObjectBytes {
				return nil, fmt.Errorf("cas batch-get response entry %d: payload %d exceeds %d", i, len(e.Data), MaxCASObjectBytes)
			}
			payloadTotal += len(e.Data)
		case CASBatchStatusNotFound, CASBatchStatusTruncatedRetry:
			if len(e.Data) != 0 {
				return nil, fmt.Errorf("cas batch-get response entry %d: status %d must carry no payload", i, e.Status)
			}
		default:
			return nil, fmt.Errorf("cas batch-get response entry %d: unknown status %d", i, e.Status)
		}
	}
	if payloadTotal > MaxCASBatchPayload {
		return nil, fmt.Errorf("cas batch-get response: found payload %d exceeds %d", payloadTotal, MaxCASBatchPayload)
	}
	body := make([]byte, 0, 12+len(entries)*37+payloadTotal)
	body = append(body, casBatchMagic[:]...)
	var u32 [4]byte
	binary.BigEndian.PutUint32(u32[:], uint32(len(entries)))
	body = append(body, u32[:]...)
	for _, e := range entries {
		body = append(body, e.Digest[:]...)
		body = append(body, e.Status)
		binary.BigEndian.PutUint32(u32[:], uint32(len(e.Data)))
		body = append(body, u32[:]...)
		body = append(body, e.Data...)
	}
	if len(body) > MaxCASBatchBody {
		return nil, fmt.Errorf("cas batch-get response: body %d exceeds %d", len(body), MaxCASBatchBody)
	}
	return body, nil
}

// DecodeCASBatchGetResponse strictly parses a batch-get response against
// the requested raw digests in request order. It checks the magic, the
// count echo, per-entry digest echo, status/payload invariants, size caps
// and the absence of trailing bytes. It does not hash found payloads:
// content-addressed callers verify SHA-256 before storing (chunk-index
// records are validated through their spawn-chunks-v1 structure instead,
// because their wire digest is the named FileID).
func DecodeCASBatchGetResponse(body []byte, wanted [][32]byte) ([]CASBatchGetEntry, error) {
	if len(body) < 12 {
		return nil, errors.New("cas batch-get: response too short for magic and count")
	}
	if !bytes.Equal(body[:8], casBatchMagic[:]) {
		return nil, errors.New("cas batch-get: bad SCB1 magic")
	}
	count := int(binary.BigEndian.Uint32(body[8:12]))
	if count != len(wanted) {
		return nil, fmt.Errorf("cas batch-get: count %d does not match request count %d", count, len(wanted))
	}
	if count < 1 || count > MaxCASBatchObjects {
		return nil, fmt.Errorf("cas batch-get: count %d out of 1..%d", count, MaxCASBatchObjects)
	}
	entries := make([]CASBatchGetEntry, 0, count)
	pos := 12
	foundPayload := 0
	for i := 0; i < count; i++ {
		if pos+37 > len(body) {
			return nil, fmt.Errorf("cas batch-get entry %d: truncated framing", i)
		}
		var d [32]byte
		copy(d[:], body[pos:pos+32])
		pos += 32
		status := body[pos]
		pos++
		n := int(binary.BigEndian.Uint32(body[pos : pos+4]))
		pos += 4
		if d != wanted[i] {
			return nil, fmt.Errorf("cas batch-get entry %d: echoed digest does not match request", i)
		}
		if n > MaxCASObjectBytes {
			return nil, fmt.Errorf("cas batch-get entry %d: payload_len %d exceeds %d", i, n, MaxCASObjectBytes)
		}
		switch status {
		case CASBatchStatusFound:
			if pos+n > len(body) {
				return nil, fmt.Errorf("cas batch-get entry %d: truncated payload", i)
			}
			foundPayload += n
			if foundPayload > MaxCASBatchPayload {
				return nil, fmt.Errorf("cas batch-get: found payload total exceeds %d", MaxCASBatchPayload)
			}
			entries = append(entries, CASBatchGetEntry{Digest: d, Status: status, Data: body[pos : pos+n]})
			pos += n
		case CASBatchStatusNotFound, CASBatchStatusTruncatedRetry:
			if n != 0 {
				return nil, fmt.Errorf("cas batch-get entry %d: status %d requires payload_len 0", i, status)
			}
			entries = append(entries, CASBatchGetEntry{Digest: d, Status: status})
		default:
			return nil, fmt.Errorf("cas batch-get entry %d: unknown status byte %d", i, status)
		}
	}
	if pos != len(body) {
		return nil, fmt.Errorf("cas batch-get: %d trailing bytes after last entry", len(body)-pos)
	}
	return entries, nil
}
