package agentobs

import (
	"runtime"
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

// R2 scaling guard: thousands of repeated lone BEGIN markers must scan
// lazily. The pre-R2 implementation eagerly split the whole remaining suffix
// for every lone BEGIN (armorBodyStart and rowsBelow), allocating O(n^2)
// bytes of []string headers; the SplitSeq/LastIndexByte scans allocate only
// O(n) small per-marker pieces plus the output builder. Measure cumulative
// Go heap bytes for one call and bound them by a loose linear multiple of
// the input (the eager version ran to roughly 100+ MB at this size).
func TestPemPrivateKeysRepeatedMarkersLinearBytes(t *testing.T) {
	const beginRSA = "-----BEGIN RSA PRIVATE KEY-----"
	const n = 3000
	text := strings.Repeat(beginRSA+"\n", n)

	runtime.GC()
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	got := pemPrivateKeys(text)
	runtime.ReadMemStats(&after)
	allocated := after.TotalAlloc - before.TotalAlloc

	if c := strings.Count(got, Redacted); c != n {
		t.Fatalf("redaction count=%d, want %d", c, n)
	}
	bound := uint64(len(text)) * 256
	t.Logf("n=%d input=%d bytes allocated=%d linear-bound=%d", n, len(text), allocated, bound)
	if allocated > bound {
		t.Fatalf("pemPrivateKeys allocated %d bytes for %d markers, exceeding linear bound %d (eager-split regression?)",
			allocated, n, bound)
	}
}
