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
	// CASProtocolVersion is the wire protocol version of the CAS sync
	// contract implemented by spawn-node-gateway (thinkseek/spawn#399,
	// node_proto::VERSION = 1). Response acks must echo it.
	CASProtocolVersion uint64 = 1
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

// ValidateIdentity checks the lease, monotonic turn sequence and event-key
// fields that are known before the captured snapshot digest is available.
// It mirrors CheckpointRequest::validate_for_job in thinkseek/spawn#399,
// which requires turn_seq >= 1.
func (r CheckpointRequest) ValidateIdentity() error {
	if r.LeaseEpoch == 0 || r.LeaseEpoch >= maxSafeInteger ||
		r.TurnSeq == 0 || r.TurnSeq >= maxSafeInteger {
		return errors.New("checkpoint: invalid lease_epoch or turn_seq")
	}
	if !ValidEventKey(r.SourceEventID) || !ValidEventKey(r.IdempotencyKey) {
		return errors.New("checkpoint: invalid source_event_id or idempotency_key")
	}
	return nil
}

func (r CheckpointRequest) Validate() error {
	if err := r.ValidateIdentity(); err != nil {
		return err
	}
	if !validCASDigest(r.Snapshot) || (r.ParentSnapshot != "" && !validCASDigest(r.ParentSnapshot)) {
		return errors.New("checkpoint: invalid snapshot digest")
	}
	return nil
}

// CASObjectPutResponse is the signed JSON acknowledgement returned by
// PUT /node/v1/cas/objects/<digest> (spawn-node-gateway
// CasObjectPutResponse). The object bytes themselves are authenticated by
// their D6 content address; the ack is checked for an exact echo.
type CASObjectPutResponse struct {
	V            uint64 `json:"v"`
	Digest       string `json:"digest"`
	Stored       bool   `json:"stored"`
	Bytes        uint64 `json:"bytes"`
	ServerTimeMs uint64 `json:"server_time_ms"`
}

// ValidateAck verifies the protocol version and that the echoed digest and
// byte count match the object that was uploaded. Stored may be false when the
// hub already held the object (deduplication).
func (r CASObjectPutResponse) ValidateAck(wantDigest string, wantBytes uint64) error {
	if r.V != CASProtocolVersion {
		return fmt.Errorf("cas object put response: unsupported protocol version %d", r.V)
	}
	if !validCASDigest(r.Digest) {
		return errors.New("cas object put response: invalid echoed digest")
	}
	if r.Digest != wantDigest {
		return fmt.Errorf("cas object put response: echoed digest %s does not match uploaded %s", r.Digest, wantDigest)
	}
	if r.Bytes != wantBytes {
		return fmt.Errorf("cas object put response: echoed bytes %d do not match uploaded %d", r.Bytes, wantBytes)
	}
	return nil
}

// CheckpointResponse is the signed JSON body returned by
// POST /node/v1/jobs/<job_id>/checkpoint (spawn-node-gateway
// CheckpointResponse).
type CheckpointResponse struct {
	V            uint64 `json:"v"`
	JobID        string `json:"job_id"`
	LeaseEpoch   uint64 `json:"lease_epoch"`
	TurnSeq      uint64 `json:"turn_seq"`
	Snapshot     string `json:"snapshot"`
	TreeDigest   string `json:"tree_digest"`
	RecordedAtMs uint64 `json:"recorded_at_ms"`
	Dedup        bool   `json:"dedup"`
	ServerTimeMs uint64 `json:"server_time_ms"`
}

// ValidateFor checks the response shape and every echoed field against the
// checkpoint request and the job id from the request target.
func (r CheckpointResponse) ValidateFor(req CheckpointRequest, jobID string) error {
	if r.V != CASProtocolVersion {
		return fmt.Errorf("checkpoint response: unsupported protocol version %d", r.V)
	}
	if !ValidJobID(r.JobID) || r.JobID != jobID {
		return fmt.Errorf("checkpoint response: job_id %q does not match target %q", r.JobID, jobID)
	}
	if r.LeaseEpoch != req.LeaseEpoch {
		return fmt.Errorf("checkpoint response: lease_epoch %d does not match request %d", r.LeaseEpoch, req.LeaseEpoch)
	}
	if r.TurnSeq != req.TurnSeq {
		return fmt.Errorf("checkpoint response: turn_seq %d does not match request %d", r.TurnSeq, req.TurnSeq)
	}
	if !validCASDigest(r.Snapshot) || r.Snapshot != req.Snapshot {
		return errors.New("checkpoint response: snapshot digest does not match request")
	}
	if !validCASDigest(r.TreeDigest) {
		return errors.New("checkpoint response: invalid tree_digest")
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
