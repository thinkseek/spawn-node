package agentobs

import (
	"strings"
	"testing"
)

// A log without a long key row comes back as is, with no row slice and no copy
// (PR #27 review). A long padded mixed-case row of the row shape still costs
// one small submatch allocation; these rows are short or single-case.
func TestLongKeyRowsUnchangedLogDoesNotAllocate(t *testing.T) {
	text := strings.Repeat("\n", 4096) + strings.Repeat("ok\n", 4096) +
		strings.Repeat("a lower-case row long enough to pass the length check, and more\n", 64)
	if allocs := testing.AllocsPerRun(10, func() { _ = longKeyRows(text) }); allocs != 0 {
		t.Fatalf("longKeyRows allocated %v times on a log without a key row", allocs)
	}
}
