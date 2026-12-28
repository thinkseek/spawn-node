package agentobs

import (
	"encoding/json"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestScrubAnyPropagatesSensitiveKeyThroughNestedMaps(t *testing.T) {
	raw := json.RawMessage(`{"password":{"value":"hunter2","extra":["s3cr3t"]},"nested":{"api_key":"tok123","value":"ok"}}`)
	got := string(redactMetadataJSON(raw))
	for _, leak := range []string{"hunter2", "s3cr3t", "tok123"} {
		if strings.Contains(got, leak) {
			t.Fatalf("secret %q leaked through nested map: %s", leak, got)
		}
	}
	if !strings.Contains(got, "ok") {
		t.Fatalf("non-secret value was redacted: %s", got)
	}
}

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
// for every lone BEGIN (armorBodyStart and the below-row scan), allocating
// O(n^2) bytes of []string headers; the SplitSeq/LastIndexByte scans allocate
// only O(n) small per-marker pieces plus the output builder. Measure
// cumulative Go heap bytes for one call and bound them by a loose linear
// multiple of the input (the eager version ran to roughly 100+ MB at this
// size).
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

// Issue #46: the lazy outward token scanner must reproduce the exact
// (far, beyond) boundaries of the former split-and-reverse walk for both
// directions, including the exact delimiter set (' ', '\t', '\r'), the
// full-token run, and the single short last token allowed next to a full
// token.
func TestBesideMarkerLazyScanBoundaries(t *testing.T) {
	full64 := strings.Repeat("A", 64)
	cases := []struct {
		name       string
		line       string
		beforeEnd  bool
		wantFar    int
		wantBeyond pemBeyond
	}{
		// BEGIN direction (left-to-right from the marker stop).
		{"begin empty", "", false, 0, beyondGutter},
		{"begin prose first rejects", " prose", false, 0, beyondText},
		{"begin short token alone rejects", "AAAA", false, 0, beyondText},
		{"begin full token then gutter", " " + full64 + " ", false, 65, beyondGutter},
		{"begin full then padded short last", " " + full64 + " QQ==", false, 70, beyondEnd},
		{"begin CR is a delimiter", " " + full64 + "\rQQ==", false, 70, beyondEnd},
		{"begin tab delimiter", "\t" + full64 + "\t", false, 65, beyondGutter},
		{"begin prose stops before later long token", " note " + full64, false, 0, beyondText},
		// END direction (right-to-left from the end touching END; unnumbered
		// strips a leading gutter/line number first).
		{"end empty", "", true, 0, beyondGutter},
		{"end delimiters only", "  \t\r", true, 0, beyondGutter},
		{"end prose rightmost rejects", "prose ", true, 0, beyondText},
		{"end single full token with trailing gap", "AKj34G== ", true, 9, beyondGutter},
		{"end full plus short last touching END", full64 + " QQ== ", true, 70, beyondGutter},
		{"end short touching END needs full to its left", "QQ== ", true, 0, beyondText},
		{"end prose left of full run", "note " + full64 + " ", true, 65, beyondText},
		{"end prose prefix before full and short", "prose " + full64 + " QQ== ", true, 70, beyondText},
		{"end CRLF trailing CR is a delimiter", full64 + " QQ==\r", true, 70, beyondGutter},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			gotFar, gotBeyond := besideMarker(tc.line, tc.beforeEnd)
			if gotFar != tc.wantFar || gotBeyond != tc.wantBeyond {
				t.Fatalf("besideMarker(%q, beforeEnd=%v) = (%d, %v); want (%d, %v)",
					tc.line, tc.beforeEnd, gotFar, gotBeyond, tc.wantFar, tc.wantBeyond)
			}
		})
	}
}

// Issue #46: the rewritten besideMarker must not allocate: it walks token
// spans directly instead of splitMarkerPieces + a tokenInfo slice. A long
// line whose first token is rejected (the repeated-marker shape) and a
// multi-token backward line both stay allocation-free.
func TestBesideMarkerLazyScanZeroAlloc(t *testing.T) {
	for _, tc := range []struct {
		name      string
		line      string
		beforeEnd bool
	}{
		{"forward rejected prefix", " " + strings.Repeat("prose ", 2000) + strings.Repeat("A", 128), false},
		{"forward full run", " " + strings.Repeat("A", 64) + " " + strings.Repeat("B", 64) + " QQ==", false},
		{"backward full run", strings.Repeat("A", 64) + " " + strings.Repeat("B", 64) + " QQ== ", true},
		{"backward rejected prose", strings.Repeat("prose ", 2000), true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			allocs := testing.AllocsPerRun(100, func() {
				_, _ = besideMarker(tc.line, tc.beforeEnd)
			})
			if allocs != 0 {
				t.Fatalf("besideMarker(%s) allocated %v times per run; want zero", tc.name, allocs)
			}
		})
	}
}

// scanRowsBelow is the pure per-line-end scan memoized by
// belowLineCache. It counts key rows in the suffix after a marker line's
// newline and returns the counted run span relative to that suffix.
func TestScanRowsBelow(t *testing.T) {
	oneRow := "MIIEowIBAAK"
	if count, rs, re := scanRowsBelow(oneRow); count != 1 || rs != 0 || re != len(oneRow) {
		t.Fatalf("single key row: count=%d rs=%d re=%d; want 1,0,%d", count, rs, re, len(oneRow))
	}
	proseOnly := "this is ordinary prose with spaces and no base64 row shape"
	if count, rs, re := scanRowsBelow(proseOnly); count != 0 || rs != 0 || re != 0 {
		t.Fatalf("prose-only: count=%d rs=%d re=%d; want 0,0,0", count, rs, re)
	}
	if count, rs, re := scanRowsBelow(""); count != 0 || rs != 0 || re != 0 {
		t.Fatalf("empty suffix: count=%d rs=%d re=%d; want 0,0,0", count, rs, re)
	}
	full64 := strings.Repeat("A", 64)
	after := "Proc-Type: 4,ENCRYPTED\n" +
		"DEK-Info: AES-128-CBC,0123456789ABCDEF0123456789ABCDEF\n\n" +
		full64 + "\n" + full64
	count, rs, re := scanRowsBelow(after)
	if count != 2 {
		t.Fatalf("armor prelude plus two rows: count=%d, want 2", count)
	}
	if rs <= 0 || rs >= len(after) {
		t.Fatalf("armor body start rs=%d out of range for afterNL len %d", rs, len(after))
	}
	if got := after[rs:re]; got != full64+"\n"+full64 {
		t.Fatalf("counted span = %q; want the two 64-char rows joined by newline", got)
	}
}

// Issue #46 scaling guard for the degenerate single-line shape: N=3000
// repeated lone markers packed on ONE line (the pre-fix besideMarker split
// the whole remainder per marker and pemPrivateKeys re-searched the line
// end / re-scanned the below region per marker, both O(N^2)). The lazy
// outward scan, cached line end and zero-row below cache keep every variant
// linear in bytes with a loose linear allocation bound and a sub-100ms run.
// Covers repeated lone BEGIN (no newline; long non-key prose next line;
// mixed prose/tokens) and repeated lone END markers.
func TestPemPrivateKeysRepeatedSameLineMarkersLinear(t *testing.T) {
	if testing.Short() {
		t.Skip("same-line scaling test skipped in -short mode")
	}
	const beginRSA = "-----BEGIN RSA PRIVATE KEY-----"
	const endRSA = "-----END RSA PRIVATE KEY-----"
	const n = 3000

	// (a) N lone BEGIN markers on one line with no newline (line runs to EOF).
	beginOneLine := strings.Repeat(beginRSA+" ", n)
	// (b) the same marker line followed by one long non-key prose line below:
	// the first marker's scan counts zero key rows and caches the shared line
	// end, so markers 2..N skip the identical below rescan.
	longProse := strings.Repeat("ordinary non-key prose words without base64 shape ", 2000)
	beginOneLineProseBelow := beginOneLine + "\n" + longProse
	// (c) mixed prose and a long base64 token between repeated BEGIN markers
	// on one line: the scanner stops at the first short prose token.
	mixedOneLine := strings.Repeat(beginRSA+" note "+strings.Repeat("A", 64)+" ", n)
	// (d) N lone END markers on one line (symmetric direction).
	endOneLine := strings.Repeat(endRSA+" ", n)
	// (e) N END markers each preceded by a full token on the same line,
	// exercising the backward lazy token run at scale.
	endTokensOneLine := strings.Repeat(strings.Repeat("D", 64)+" "+endRSA+" ", n)

	cases := []struct {
		name           string
		in             string
		wantRedacts    int
		mustNotContain string
	}{
		{"begin same line no newline", beginOneLine, n, "PRIVATE KEY-----"},
		{"begin same line long prose below", beginOneLineProseBelow, n, "PRIVATE KEY-----"},
		{"begin same line mixed prose tokens", mixedOneLine, n, "PRIVATE KEY-----"},
		{"end same line no newline", endOneLine, n, "PRIVATE KEY-----"},
		{"end same line full tokens", endTokensOneLine, n, strings.Repeat("D", 64)},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			runtime.GC()
			var before, after runtime.MemStats
			runtime.ReadMemStats(&before)
			start := time.Now()
			got := pemPrivateKeys(tc.in)
			elapsed := time.Since(start)
			runtime.ReadMemStats(&after)
			allocated := after.TotalAlloc - before.TotalAlloc

			if c := strings.Count(got, Redacted); c != tc.wantRedacts {
				t.Fatalf("redaction count=%d, want %d", c, tc.wantRedacts)
			}
			if strings.Contains(got, tc.mustNotContain) {
				t.Fatalf("the shape %q survived redaction", tc.mustNotContain)
			}
			bound := uint64(len(tc.in)) * 256
			t.Logf("n=%d input=%d bytes elapsed=%v allocated=%d linear-bound=%d",
				n, len(tc.in), elapsed, allocated, bound)
			if allocated > bound {
				t.Fatalf("pemPrivateKeys allocated %d bytes for %d same-line markers, exceeding linear bound %d (quadratic split/rescans?)",
					allocated, n, bound)
			}
			if elapsed > 100*time.Millisecond {
				t.Fatalf("pemPrivateKeys took %v for %d same-line markers; expected a linear lazy scan under 100ms", elapsed, n)
			}
			if twice := pemPrivateKeys(got); twice != got {
				t.Fatalf("redaction not idempotent at same-line scale")
			}
		})
	}
}

// Below-scan cache scaling guards for two same-line shapes that would be
// quadratic without memoization and beyondEnd short-circuiting:
//  1. N same-line beyondEnd BEGINs above a large multi-row block: beyondEnd
//     closes the key on the marker line and must skip scanning below.
//  2. N same-line beyondText BEGINs above one huge key row: count==1 is
//     below pemKeyRun, so caching only zero-row scans would rescan the row
//     for every marker.
//
// Both shapes must stay linear with a sub-100ms call, a loose linear
// allocation bound, and full redaction.
func TestPemPrivateKeysSameLineBelowScanCacheLinear(t *testing.T) {
	if testing.Short() {
		t.Skip("below-cache scaling test skipped in -short mode")
	}
	const beginRSA = "-----BEGIN RSA PRIVATE KEY-----"
	const n = 3000
	full64 := strings.Repeat("AbCdEf01", 8) // 64 strict-base64 mixed-case bytes
	shortLast := "QQ=="

	// Shape 1: every one of the N same-line BEGINs closes its key on the
	// marker line (one full token then the padded short last token), above
	// a large 600-row mixed-case block.
	beyondEndLine := strings.Repeat(beginRSA+" "+full64+" "+shortLast+" ", n)
	largeBlock := strings.Repeat(full64+"\n", 600)
	shapeBeyondEnd := beyondEndLine + "\n" + largeBlock

	// Shape 2: N same-line beyondText BEGINs (each followed by a short
	// prose token that rejects the full run) above a single 200 KiB row.
	beyondTextLine := strings.Repeat(beginRSA+" prose ", n)
	hugeRow := strings.Repeat("AbCdEf01", 25000) // 200,000 bytes
	shapeOneHugeRow := beyondTextLine + "\n" + hugeRow

	for _, tc := range []struct {
		name           string
		in             string
		wantRedacts    int
		mustNotContain string
	}{
		{"beyondEnd markers above large block", shapeBeyondEnd, n, full64},
		{"beyondText markers above one huge row", shapeOneHugeRow, n, hugeRow},
	} {
		t.Run(tc.name, func(t *testing.T) {
			runtime.GC()
			var before, after runtime.MemStats
			runtime.ReadMemStats(&before)
			start := time.Now()
			got := pemPrivateKeys(tc.in)
			elapsed := time.Since(start)
			runtime.ReadMemStats(&after)
			allocated := after.TotalAlloc - before.TotalAlloc

			if c := strings.Count(got, Redacted); c < tc.wantRedacts {
				t.Fatalf("redaction count=%d, want at least %d", c, tc.wantRedacts)
			}
			if strings.Contains(got, "PRIVATE KEY-----") {
				t.Fatalf("marker text survived redaction")
			}
			if strings.Contains(got, tc.mustNotContain) {
				t.Fatalf("below key shape (%d bytes) survived redaction", len(tc.mustNotContain))
			}
			bound := uint64(len(tc.in)) * 256
			t.Logf("n=%d input=%d bytes elapsed=%v allocated=%d linear-bound=%d",
				n, len(tc.in), elapsed, allocated, bound)
			if allocated > bound {
				t.Fatalf("pemPrivateKeys allocated %d bytes > linear bound %d (below scan not cached?)",
					allocated, bound)
			}
			if elapsed > 100*time.Millisecond {
				t.Fatalf("pemPrivateKeys took %v for %d same-line markers; expected O(n) under 100ms (Theta(N*M) rescan?)",
					elapsed, n)
			}
			if twice := pemPrivateKeys(got); twice != got {
				t.Fatalf("redaction not idempotent at same-line cache scale")
			}
		})
	}
}
