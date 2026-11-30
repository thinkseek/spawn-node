package agentobs

import (
	"strings"
	"testing"
)

// A log without a long key row comes back as is: no row slice and no copy, so
// a 32 MiB log costs no extra memory (PR #27 review).
func TestLongKeyRowsUnchangedLogDoesNotAllocate(t *testing.T) {
	text := strings.Repeat("\n", 4096) + strings.Repeat("ok\n", 4096) +
		strings.Repeat("a lower-case row long enough to pass the length check, and more\n", 64)
	if allocs := testing.AllocsPerRun(10, func() { _ = longKeyRows(text) }); allocs != 0 {
		t.Fatalf("longKeyRows allocated %v times on a log without a key row", allocs)
	}
}
