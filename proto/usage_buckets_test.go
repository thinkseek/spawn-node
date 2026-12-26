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
