package proto

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
)

const (
	// RawSessionSegmentsPath is the signed v1 endpoint for source-encrypted raw session segments.
	RawSessionSegmentsPath = "/node/v1/raw-sessions/segments"
	// FeatureRawArchive is the Ack.Features capability key for raw session archival.
	FeatureRawArchive = "raw-archive"
	// MaxRawSessionMetaBytes bounds the metadata JSON line (16 KiB).
	MaxRawSessionMetaBytes = 16 * 1024
	// MaxRawSessionCiphertextBytes bounds one SRW1 ciphertext segment (16 MiB).
	MaxRawSessionCiphertextBytes = 16 * 1024 * 1024
	// SRW1HeaderLen is the fixed byte length of an SRW1 container header.
	SRW1HeaderLen = 52
	// SRW1PubKeyPrefix prefixes encoded X25519 archive public keys.
	SRW1PubKeyPrefix = "srw1pub_"
)

// RawSessionSegmentMeta is the signed single-line JSON metadata preceding "\n" and SRW1 ciphertext.
type RawSessionSegmentMeta struct {
	V                int    `json:"v"`
	CellID           string `json:"cell_id"`
	SourceKind       string `json:"source_kind"`
	Engine           string `json:"engine"`
	ArtifactKind     string `json:"artifact_kind"`
	SessionKey       string `json:"session_key"`
	LogicalPath      string `json:"logical_path"`
	JobID            string `json:"job_id,omitempty"`
	LeaseEpoch       uint64 `json:"lease_epoch,omitempty"`
	SpawnSessionID   string `json:"spawn_session_id,omitempty"`
	NativeSessionID  string `json:"native_session_id,omitempty"`
	Generation       uint64 `json:"generation"`
	ByteOffset       uint64 `json:"byte_offset"`
	PlainBytes       uint64 `json:"plain_bytes"`
	PlainSHA256      string `json:"plain_sha256"`
	CiphertextBytes  uint64 `json:"ciphertext_bytes"`
	CiphertextSHA256 string `json:"ciphertext_sha256"`
	RecipientKeyID   string `json:"recipient_key_id"`
	CapturedAtMs     uint64 `json:"captured_at_ms"`
}

// RawSessionSegmentAnswer is the signed gateway response for POST /node/v1/raw-sessions/segments.
type RawSessionSegmentAnswer struct {
	V              int    `json:"v"`
	ServerTimeMs   uint64 `json:"server_time_ms"`
	SegmentID      int64  `json:"segment_id"`
	Deduplicated   bool   `json:"deduplicated"`
	StorageBackend string `json:"storage_backend"`
	StorageKey     string `json:"storage_key"`
}

// ValidRawArchivePubKey reports whether raw is a syntactically valid srw1pub_<43 b64url> key.
func ValidRawArchivePubKey(raw string) bool {
	enc, ok := strings.CutPrefix(strings.TrimSpace(raw), SRW1PubKeyPrefix)
	if !ok || len(enc) != 43 {
		return false
	}
	for i := 0; i < len(enc); i++ {
		c := enc[i]
		if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_') {
			return false
		}
	}
	return true
}

// MarshalRawSessionSegmentMeta serializes m to compact single-line JSON for signing.
func MarshalRawSessionSegmentMeta(m RawSessionSegmentMeta) ([]byte, error) {
	if m.V == 0 {
		m.V = 1
	}
	if m.V != 1 || m.CellID == "" || m.SourceKind == "" || m.Engine == "" || m.ArtifactKind == "" {
		return nil, errors.New("raw session meta missing required identity fields")
	}
	if m.SessionKey == "" || m.LogicalPath == "" || m.PlainBytes == 0 || m.CiphertextBytes < SRW1HeaderLen {
		return nil, errors.New("raw session meta invalid size/path fields")
	}
	if !IsLowerHex(m.PlainSHA256, 64) || !IsLowerHex(m.CiphertextSHA256, 64) || !IsLowerHex(m.RecipientKeyID, 16) {
		return nil, errors.New("raw session meta invalid digest/key_id")
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(m); err != nil {
		return nil, err
	}
	line := bytes.TrimSuffix(buf.Bytes(), []byte("\n"))
	if len(line) > MaxRawSessionMetaBytes {
		return nil, fmt.Errorf("raw session meta %d bytes exceeds %d", len(line), MaxRawSessionMetaBytes)
	}
	return line, nil
}
