package proto

import (
	"encoding/json"
	"strings"
	"testing"
)

// TestAckFeaturesAreOptionalAndUnknownSafe: a new gateway's answer carries
// the features map; the daemon reads it, and an answer without it (an old
// gateway, or one rolled back) still parses. Unknown keys are ignored, as
// every signed answer's are.
func TestAckFeaturesAreOptionalAndUnknownSafe(t *testing.T) {
	with := `{"v":1,"server_time_ms":1,"next_beat_ms":1000,"lease_ttl_s":90,
	          "features":{"usage-report":1},"future_feature":{"x":true}}`
	var ack Ack
	if err := json.Unmarshal([]byte(with), &ack); err != nil {
		t.Fatal(err)
	}
	if ack.Features[UsageReportCapability] != 1 {
		t.Fatalf("features %+v", ack.Features)
	}

	var old Ack
	if err := json.Unmarshal([]byte(`{"v":1,"server_time_ms":1,"next_beat_ms":1000,"lease_ttl_s":90}`), &old); err != nil {
		t.Fatal(err)
	}
	if old.Features != nil {
		t.Fatalf("features from an answer without them: %+v", old.Features)
	}
	raw, err := json.Marshal(old)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "features") {
		t.Fatalf("an absent capability map must omit the key: %s", raw)
	}
}
