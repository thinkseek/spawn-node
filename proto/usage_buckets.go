package proto

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
)

// NodeUsagePath is the signed route for batched hourly node-side token buckets.
const NodeUsagePath = "/node/v1/usage"

// MaxUsageBuckets bounds the number of hourly buckets carried in one upload.
const MaxUsageBuckets = 256

// HourMs is one UTC hour in milliseconds.
const HourMs int64 = 3_600_000

// maxUsageInt bounds every numeric usage field strictly below 2^53.
const maxUsageInt int64 = 1 << 53

// NodeUsageBucket is one zero-secret cumulative UTC-hour token bucket for
// `(source, model)`. Never carries conversation text, emails, or credentials.
type NodeUsageBucket struct {
	Source           string `json:"source"`
	Model            string `json:"model"`
	BucketMs         int64  `json:"bucket_ms"`
	Messages         int64  `json:"messages"`
	InputTokens      int64  `json:"input_tokens"`
	OutputTokens     int64  `json:"output_tokens"`
	CacheWriteTokens int64  `json:"cache_write_tokens"`
	CacheReadTokens  int64  `json:"cache_read_tokens"`
	ObservedAtMs     int64  `json:"observed_at_ms"`
}

// NodeUsagePush is the request body of POST /node/v1/usage.
type NodeUsagePush struct {
	V       int               `json:"v"`
	CellID  string            `json:"cell_id"`
	Buckets []NodeUsageBucket `json:"buckets"`
}

// NodeUsageAnswer is the signed control-plane response to POST /node/v1/usage.
type NodeUsageAnswer struct {
	V            int    `json:"v"`
	ServerTimeMs uint64 `json:"server_time_ms"`
	Accepted     int64  `json:"accepted"`
	Skipped      int64  `json:"skipped"`
}

// ValidNodeUsageSource reports whether s is a closed usage source slug.
func ValidNodeUsageSource(s string) bool {
	switch s {
	case "claude", "codex", "agy", "t3", "astergate":
		return true
	}
	return false
}

// Validate checks bounds and closed vocabularies on a NodeUsagePush.
func (p NodeUsagePush) Validate() error {
	if p.V != 1 {
		return fmt.Errorf("usage: unsupported version %d", p.V)
	}
	if p.CellID == "" || len(p.CellID) > 64 {
		return errors.New("usage: invalid cell_id")
	}
	if len(p.Buckets) > MaxUsageBuckets {
		return fmt.Errorf("usage: %d buckets exceeds max %d", len(p.Buckets), MaxUsageBuckets)
	}
	for i, b := range p.Buckets {
		if !ValidNodeUsageSource(b.Source) {
			return fmt.Errorf("usage[%d]: invalid source %q", i, b.Source)
		}
		if b.Model == "" || len(b.Model) > 160 || !validReportString(b.Model) {
			return fmt.Errorf("usage[%d]: invalid model", i)
		}
		if b.BucketMs <= 0 || b.BucketMs >= maxUsageInt || b.BucketMs%HourMs != 0 {
			return fmt.Errorf("usage[%d]: bucket_ms must be positive UTC hour below 2^53", i)
		}
		if b.Messages < 0 || b.Messages >= maxUsageInt ||
			b.InputTokens < 0 || b.InputTokens >= maxUsageInt ||
			b.OutputTokens < 0 || b.OutputTokens >= maxUsageInt ||
			b.CacheWriteTokens < 0 || b.CacheWriteTokens >= maxUsageInt ||
			b.CacheReadTokens < 0 || b.CacheReadTokens >= maxUsageInt {
			return fmt.Errorf("usage[%d]: count out of bounds", i)
		}
		if b.ObservedAtMs <= 0 || b.ObservedAtMs >= maxUsageInt {
			return fmt.Errorf("usage[%d]: observed_at_ms required below 2^53", i)
		}
	}
	return nil
}

// ParseNodeUsagePush strictly decodes and validates a POST /node/v1/usage body.
func ParseNodeUsagePush(raw []byte) (NodeUsagePush, error) {
	if len(raw) > MaxAgentEventsBody {
		return NodeUsagePush{}, ErrBodyTooLarge
	}
	if err := ValidateJSON(raw); err != nil {
		return NodeUsagePush{}, err
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var p NodeUsagePush
	if err := dec.Decode(&p); err != nil {
		return NodeUsagePush{}, err
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		return NodeUsagePush{}, errors.New("usage: trailing data")
	}
	if err := p.Validate(); err != nil {
		return NodeUsagePush{}, err
	}
	return p, nil
}
