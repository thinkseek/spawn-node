package proto

import (
	"encoding/json"
	"testing"
)

func TestNodeUsagePushValidation(t *testing.T) {
	hour := int64(1798002000000)
	hour -= hour % HourMs
	good := NodeUsagePush{
		V: 1, CellID: "c0",
		Buckets: []NodeUsageBucket{{
			Source: "claude", Model: "claude-opus-5-5", BucketMs: hour,
			Messages: 2, InputTokens: 100, OutputTokens: 20, ObservedAtMs: hour + 5000,
		}},
	}
	raw, err := json.Marshal(good)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ParseNodeUsagePush(raw); err != nil {
		t.Fatalf("valid push rejected: %v", err)
	}
	bad := good
	bad.Buckets = []NodeUsageBucket{{Source: "evil", Model: "m", BucketMs: hour, ObservedAtMs: hour}}
	if err := bad.Validate(); err == nil {
		t.Fatal("expected invalid source to fail")
	}
	bad.Buckets = []NodeUsageBucket{{Source: "agy", Model: "gemini-4-neon", BucketMs: hour + 1, ObservedAtMs: hour}}
	if err := bad.Validate(); err == nil {
		t.Fatal("expected non-hourly bucket_ms to fail")
	}
}

// Audit 146 P2-5: every numeric usage field is rejected at or above 2^53,
// and ParseNodeUsagePush applies strict JSON validation.
func TestNodeUsagePushNumericBoundsAndStrictJSONAudit146(t *testing.T) {
	hour := int64(1798002000000)
	hour -= hour % HourMs
	const maxInt = int64(1) << 53
	good := NodeUsagePush{
		V: 1, CellID: "c0",
		Buckets: []NodeUsageBucket{{
			Source: "claude", Model: "claude-opus-5-5", BucketMs: hour,
			Messages: 2, InputTokens: 100, OutputTokens: 20, ObservedAtMs: hour + 5000,
		}},
	}
	if err := good.Validate(); err != nil {
		t.Fatalf("valid push rejected: %v", err)
	}
	justBelow := good
	justBelow.Buckets = []NodeUsageBucket{{
		Source: "claude", Model: "m", BucketMs: hour,
		Messages: maxInt - 1, InputTokens: maxInt - 1, OutputTokens: maxInt - 1,
		CacheWriteTokens: maxInt - 1, CacheReadTokens: maxInt - 1, ObservedAtMs: maxInt - 1,
	}}
	if err := justBelow.Validate(); err != nil {
		t.Fatalf("2^53-1 bounds rejected: %v", err)
	}
	badCases := map[string]func(*NodeUsageBucket){
		"bucket_ms":          func(b *NodeUsageBucket) { b.BucketMs = ((maxInt / HourMs) + 1) * HourMs },
		"messages":           func(b *NodeUsageBucket) { b.Messages = maxInt },
		"input_tokens":       func(b *NodeUsageBucket) { b.InputTokens = maxInt },
		"output_tokens":      func(b *NodeUsageBucket) { b.OutputTokens = maxInt },
		"cache_write_tokens": func(b *NodeUsageBucket) { b.CacheWriteTokens = maxInt },
		"cache_read_tokens":  func(b *NodeUsageBucket) { b.CacheReadTokens = maxInt },
		"observed_at_ms":     func(b *NodeUsageBucket) { b.ObservedAtMs = maxInt },
	}
	for name, mutate := range badCases {
		bad := good
		bucket := good.Buckets[0]
		mutate(&bucket)
		bad.Buckets = []NodeUsageBucket{bucket}
		if err := bad.Validate(); err == nil {
			t.Errorf("%s at/above 2^53 accepted", name)
		}
	}
	for _, raw := range [][]byte{
		[]byte(`{"v":1,"cell_id":"c0","cell_id":"c0","buckets":[]}`),
		[]byte("{\"v\":1,\"cell_id\":\"c\xff0\",\"buckets\":[]}"),
		[]byte(`{"v":1,"cell_id":"c0","buckets":[{"source":"agy","model":"m","bucket_ms":3600000,"messages":9007199254740992,"observed_at_ms":1}]}`),
	} {
		if _, err := ParseNodeUsagePush(raw); err == nil {
			t.Errorf("ParseNodeUsagePush accepted strict-JSON violation %q", raw)
		}
	}
}
