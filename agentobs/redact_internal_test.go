package agentobs

import (
	"strings"
	"testing"
)

// A log without a key shape comes back as the same string, with no builder
// copy and no allocation (parity with spawn-core's Cow::Borrowed fast path).
// The repeated long rows are single-case lower-case, so the markerless stray
// rule deliberately skips them.
func TestPemPrivateKeysUnchangedLogDoesNotAllocate(t *testing.T) {
	text := strings.Repeat("\n", 4096) + strings.Repeat("ok\n", 4096) +
		strings.Repeat("a lower-case row long enough to pass the length check, and more\n", 64)
	if got := pemPrivateKeys(text); got != text {
		t.Fatalf("pemPrivateKeys changed a log without a key shape:\n got: %q\nwant: %q", got, text)
	}
	if allocs := testing.AllocsPerRun(10, func() { _ = pemPrivateKeys(text) }); allocs != 0 {
		t.Fatalf("pemPrivateKeys allocated %v times on a log without a key row", allocs)
	}
}
