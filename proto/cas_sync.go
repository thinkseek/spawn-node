package proto

import (
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
)

const (
	CASHavePath       = "/node/v1/cas/have"
	CASObjectsPath    = "/node/v1/cas/objects/"
	MaxCASHaveDigests = 1024
	MaxCASHaveBody    = 80 * 1024
	MaxCASObjectBytes = 4 * 1024 * 1024
	MaxCheckpointBody = 4 * 1024
)

const checkpointSuffix = "/checkpoint"

// CASObjectKind identifies the physical object sent in a CAS PUT. Chunk
// includes ordinary file blobs that fit in a single object.
type CASObjectKind string

const (
	CASChunk      CASObjectKind = "chunk"
	CASChunkIndex CASObjectKind = "chunk_index"
	CASTree       CASObjectKind = "tree"
	CASSnapshot   CASObjectKind = "snapshot"
)

// CASHaveRequest probes the hub's CAS for a batch of logical D6 addresses.
type CASHaveRequest struct {
	JobEpoch
	Digests []string `json:"digests"`
}

func (r CASHaveRequest) Validate() error {
	if err := validateCASLease(r.JobEpoch); err != nil {
		return err
	}
	if len(r.Digests) == 0 || len(r.Digests) > MaxCASHaveDigests {
		return fmt.Errorf("cas have: want 1 to %d digests", MaxCASHaveDigests)
	}
	for _, d := range r.Digests {
		if !validCASDigest(d) {
			return fmt.Errorf("cas have: invalid digest %q", d)
		}
	}
	return nil
}

// CASHaveResponse partitions the requested digests by presence at the hub.
type CASHaveResponse struct {
	Have    []string `json:"have"`
	Missing []string `json:"missing"`
}

// CheckpointRequest advances a job's checkpoint to a verified D6 snapshot.
type CheckpointRequest struct {
	LeaseEpoch     uint64 `json:"lease_epoch"`
	TurnSeq        uint64 `json:"turn_seq"`
	ParentSnapshot string `json:"parent_snapshot,omitempty"`
	Snapshot       string `json:"snapshot"`
	SourceEventID  string `json:"source_event_id"`
	IdempotencyKey string `json:"idempotency_key"`
}

func (r CheckpointRequest) Validate() error {
	if r.LeaseEpoch == 0 || r.LeaseEpoch >= maxSafeInteger || r.TurnSeq >= maxSafeInteger {
		return errors.New("checkpoint: invalid lease_epoch or turn_seq")
	}
	if !validCASDigest(r.Snapshot) || (r.ParentSnapshot != "" && !validCASDigest(r.ParentSnapshot)) {
		return errors.New("checkpoint: invalid snapshot digest")
	}
	if !ValidEventKey(r.SourceEventID) || !ValidEventKey(r.IdempotencyKey) {
		return errors.New("checkpoint: invalid source_event_id or idempotency_key")
	}
	return nil
}

// CASObjectTarget constructs the exact signed target. Omit kind for GET.
func CASObjectTarget(digest string, lease JobEpoch, kind CASObjectKind) (string, error) {
	if !validCASDigest(digest) {
		return "", fmt.Errorf("cas object: invalid digest %q", digest)
	}
	if err := validateCASLease(lease); err != nil {
		return "", err
	}
	target := CASObjectsPath + digest + "?job_id=" + lease.JobID + "&lease_epoch=" + strconv.FormatUint(lease.LeaseEpoch, 10)
	switch kind {
	case "":
	case CASChunk, CASChunkIndex, CASTree, CASSnapshot:
		target += "&kind=" + string(kind)
	default:
		return "", fmt.Errorf("cas object: invalid kind %q", kind)
	}
	return target, ValidateTarget(target)
}

func CheckpointTarget(jobID string) (string, error) {
	path := "/node/v1/jobs/" + jobID + checkpointSuffix
	if !isCheckpointPath(path) {
		return "", fmt.Errorf("checkpoint: invalid job_id %q", jobID)
	}
	return path, ValidateTarget(path)
}

func isCheckpointPath(path string) bool {
	job, ok := strings.CutPrefix(path, "/node/v1/jobs/")
	job, hasSuffix := strings.CutSuffix(job, checkpointSuffix)
	return ok && hasSuffix && ValidJobID(job)
}

func validateCASLease(lease JobEpoch) error {
	if !ValidJobID(lease.JobID) || lease.LeaseEpoch == 0 || lease.LeaseEpoch >= maxSafeInteger {
		return errors.New("cas sync: invalid job_id or lease_epoch")
	}
	return nil
}

func validCASDigest(digest string) bool {
	hex, ok := strings.CutPrefix(digest, "sha256:")
	return ok && IsLowerHex(hex, 64)
}

func validCASObjectQuery(method, query string) bool {
	params, err := url.ParseQuery(query)
	if err != nil {
		return false
	}
	job, epoch := params["job_id"], params["lease_epoch"]
	if len(job) != 1 || !ValidJobID(job[0]) || len(epoch) != 1 {
		return false
	}
	n, err := ParseDecimal(epoch[0])
	if err != nil || n == 0 {
		return false
	}
	switch method {
	case http.MethodGet:
		return len(params) == 2 && strings.Count(query, "&") == 1
	case http.MethodPut:
		kind := params["kind"]
		if len(params) != 3 || len(kind) != 1 || strings.Count(query, "&") != 2 {
			return false
		}
		switch CASObjectKind(kind[0]) {
		case CASChunk, CASChunkIndex, CASTree, CASSnapshot:
			return true
		}
	}
	return false
}
