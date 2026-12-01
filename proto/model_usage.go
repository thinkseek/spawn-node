package proto

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
)

// ModelUsageEventKind is the `agent.observed` event kind that carries one
// model call's token usage (spawn-core `node_proto::agent::MODEL_USAGE`).
const ModelUsageEventKind = "model_usage"

// ModelUsage is the metadata of a ModelUsageEventKind entry: exactly the
// members spawn-core's `agent::usage_of` reads (it refuses any other member,
// a missing one, an empty message id or model, and a negative count).
type ModelUsage struct {
	MessageID        string `json:"message_id"`
	Model            string `json:"model"`
	InputTokens      uint64 `json:"input_tokens"`
	OutputTokens     uint64 `json:"output_tokens"`
	CacheWriteTokens uint64 `json:"cache_write_tokens"`
	CacheReadTokens  uint64 `json:"cache_read_tokens"`
}

// ModelUsageAt is one model call's usage at the entry's observed_at_ms.
type ModelUsageAt struct {
	ModelUsage
	AtMs int64
}

// UsageOf returns every model call p records, in order, read as
// spawn-core's `agent::usage_of` reads them: an entry of another event kind
// is skipped; a ModelUsageEventKind entry without observed_at_ms, or with
// metadata of another shape, is an error (refused, never dropped).
func UsageOf(p AgentEventsPush) ([]ModelUsageAt, error) {
	var out []ModelUsageAt
	for i, e := range p.Events {
		d := e.Kind.Detail
		if d.EventKind != ModelUsageEventKind {
			continue
		}
		u, err := parseModelUsage(d.Metadata)
		if err != nil {
			return nil, fmt.Errorf("model_usage: events[%d]: %w", i, err)
		}
		if d.ObservedAtMs == nil {
			return nil, fmt.Errorf("model_usage: events[%d]: no observed_at_ms", i)
		}
		out = append(out, ModelUsageAt{ModelUsage: u, AtMs: *d.ObservedAtMs})
	}
	return out, nil
}

func parseModelUsage(raw json.RawMessage) (ModelUsage, error) {
	// Every member is required: decode into pointers first.
	var m struct {
		MessageID        *string `json:"message_id"`
		Model            *string `json:"model"`
		InputTokens      *uint64 `json:"input_tokens"`
		OutputTokens     *uint64 `json:"output_tokens"`
		CacheWriteTokens *uint64 `json:"cache_write_tokens"`
		CacheReadTokens  *uint64 `json:"cache_read_tokens"`
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&m); err != nil {
		return ModelUsage{}, err
	}
	if m.MessageID == nil || m.Model == nil || m.InputTokens == nil || m.OutputTokens == nil ||
		m.CacheWriteTokens == nil || m.CacheReadTokens == nil {
		return ModelUsage{}, errors.New("missing member")
	}
	if *m.MessageID == "" || *m.Model == "" {
		return ModelUsage{}, errors.New("empty message_id or model")
	}
	return ModelUsage{
		MessageID:        *m.MessageID,
		Model:            *m.Model,
		InputTokens:      *m.InputTokens,
		OutputTokens:     *m.OutputTokens,
		CacheWriteTokens: *m.CacheWriteTokens,
		CacheReadTokens:  *m.CacheReadTokens,
	}, nil
}
