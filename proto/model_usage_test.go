package proto_test

import (
	"strings"
	"testing"

	"github.com/thinkseek/spawn-node/proto"
)

// SpawnCoreGoPush is `GO_PUSH` of spawn-core `node_proto::agent` tests
// (thinkseek/spawn crates/spawn-core/src/node_proto/agent.rs), verbatim: the
// push whose model_usage entry `agent::usage_of` reads as one model.usage.
const SpawnCoreGoPush = `{"v":1,"cell_id":"c0","terminal":"t7","fidelity":"session_enriched","latest_key":"k-2","events":[{"source_event_id":"n252:t7:k-1","kind":{"name":"agent.observed","detail":{"terminal_address":"t7","engine":"claude","native_session_id":"nat-1","fidelity":"session_enriched","origins":["herdr_pty","native_session"],"event_kind":"tool_started","summary":"Bash: cargo test","observed_at_ms":1764400000000,"metadata":{"tool_name":"Bash"}}}},{"source_event_id":"n252:t7:k-2","kind":{"name":"agent.observed","detail":{"terminal_address":"t7","engine":"claude","native_session_id":"nat-1","fidelity":"session_enriched","origins":["native_session"],"event_kind":"model_usage","observed_at_ms":1764400000000,"metadata":{"message_id":"msg_01","model":"claude-opus-5-5","input_tokens":1200,"output_tokens":340,"cache_write_tokens":5000,"cache_read_tokens":80000}}}}]}`

func TestUsageOfReadsTheSpawnCoreVector(t *testing.T) {
	push, err := proto.ParseAgentEventsPush([]byte(SpawnCoreGoPush))
	if err != nil {
		t.Fatal(err)
	}
	got, err := proto.UsageOf(push)
	if err != nil {
		t.Fatal(err)
	}
	want := []proto.ModelUsageAt{{
		ModelUsage: proto.ModelUsage{
			MessageID: "msg_01", Model: "claude-opus-5-5",
			InputTokens: 1200, OutputTokens: 340, CacheWriteTokens: 5000, CacheReadTokens: 80000,
		},
		AtMs: 1764400000000,
	}}
	if len(got) != 1 || got[0] != want[0] {
		t.Fatalf("UsageOf = %+v, want %+v", got, want)
	}
}

// The cases spawn-core's `malformed_usage_is_refused_not_dropped` refuses.
func TestUsageOfRefusesWhatSpawnCoreRefuses(t *testing.T) {
	for _, broken := range []string{
		strings.Replace(SpawnCoreGoPush, `"message_id":"msg_01"`, `"message_id":""`, 1),
		strings.Replace(SpawnCoreGoPush, `"input_tokens":1200`, `"input_tokens":-1`, 1),
		strings.Replace(SpawnCoreGoPush, `,"cache_read_tokens":80000`, ``, 1),
		strings.Replace(SpawnCoreGoPush, `"cache_read_tokens":80000`, `"cache_read_tokens":80000,"usd":3`, 1),
		strings.Replace(SpawnCoreGoPush, `"event_kind":"model_usage","observed_at_ms":1764400000000`, `"event_kind":"model_usage"`, 1),
	} {
		push, err := proto.ParseAgentEventsPush([]byte(broken))
		if err != nil {
			t.Fatalf("a valid push: %v", err)
		}
		if u, err := proto.UsageOf(push); err == nil {
			t.Fatalf("UsageOf(%s) = %+v, want an error", broken, u)
		}
	}
}
