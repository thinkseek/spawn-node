package agentobs

import (
	"os"
	"strings"
	"testing"
)

// Audit 175 P2-4: a valid line of exactly MaxUsageLineBytes followed by '\n'
// is parsed, not dropped as oversized.
func TestSessionTailerExactMaxUsageLineParsed(t *testing.T) {
	_, file, tl := tailerFixture(t)
	base := `{"type":"assistant","timestamp":"2026-11-04T05:46:12.345Z","message":{"id":"msg_exact","model":"m","usage":{"input_tokens":1},"pad":"` + `"}}`
	if len(base) > MaxUsageLineBytes {
		t.Fatalf("fixture base %d exceeds MaxUsageLineBytes", len(base))
	}
	line := base[:len(base)-3] + strings.Repeat("a", MaxUsageLineBytes-len(base)) + `"}}`
	if len(line) != MaxUsageLineBytes {
		t.Fatalf("line length = %d, want %d", len(line), MaxUsageLineBytes)
	}
	if err := os.WriteFile(file, []byte(line+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	got, complete, err := tl.Poll(true)
	if err != nil || !complete || len(got) != 1 || got[0].MessageID != "msg_exact" {
		t.Fatalf("exact-cap line: got %+v complete=%v err=%v", got, complete, err)
	}
}
