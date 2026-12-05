package agentobs_test

import (
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/thinkseek/spawn-node/agentobs"
)

// pemParityFakeRows builds deterministic fake base64 key rows from SHA-256 of
// little-endian counters — never real key material — mirroring spawn-core's
// `fake_rows`: nbytes bytes' worth of base64 in rows of width, the last row
// short and padded as a PEM encoder leaves it.
func pemParityFakeRows(t *testing.T, nbytes, width int) []string {
	t.Helper()
	const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
	padding := (3 - nbytes%3) % 3
	need := (nbytes+2)/3*4 - padding
	var body strings.Builder
	body.Grow(need + padding)
	for counter := uint32(0); body.Len() < need; counter++ {
		var le [4]byte
		binary.LittleEndian.PutUint32(le[:], counter)
		sum := sha256.Sum256(le[:])
		for _, b := range sum {
			if body.Len() >= need {
				break
			}
			body.WriteByte(alphabet[int(b)%64])
		}
	}
	body.WriteString(strings.Repeat("=", padding))
	all := body.String()
	rows := make([]string, 0, (len(all)+width-1)/width)
	for i := 0; i < len(all); i += width {
		end := min(i+width, len(all))
		rows = append(rows, all[i:end])
	}
	return rows
}

func pemWrapBox(lines ...string) string {
	out := make([]string, len(lines))
	for i, line := range lines {
		out[i] = "│ " + line + " │"
	}
	return strings.Join(out, "\n")
}

func pemWrapLineNumbers(lines ...string) string {
	out := make([]string, len(lines))
	for i, line := range lines {
		out[i] = fmt.Sprintf("%6d→%s", i+1, line)
	}
	return strings.Join(out, "\n")
}

func pemWrapDiffRemoved(lines ...string) string {
	out := make([]string, len(lines))
	for i, line := range lines {
		out[i] = "-" + line
	}
	return strings.Join(out, "\n")
}

// assertNoRows survives fails the test if any fake key row remains in got.
func assertNoRowsSurvive(t *testing.T, got string, rows ...string) {
	t.Helper()
	for i, row := range rows {
		if row != "" && strings.Contains(got, row) {
			t.Fatalf("fake key row %d survived redaction:\nrow: %q\ngot: %q", i+1, row, got)
		}
	}
}

// Issue #28: a legacy encrypted RSA PEM (Proc-Type/DEK-Info armor headers
// closed by a blank line) with only the BEGIN marker visible must take the
// ciphertext rows after the prelude, including the short last row — plain and
// behind box, line-number and unified-diff gutters.
func TestRedactPEMIssue28LegacyEncryptedArmor(t *testing.T) {
	r := agentobs.Redacted
	const beginRSA = "-----BEGIN RSA PRIVATE KEY-----"
	const encHeaders = "Proc-Type: 4,ENCRYPTED\n" +
		"DEK-Info: AES-128-CBC,0123456789ABCDEF0123456789ABCDEF"

	// 1190 hash-derived bytes ≈ a 2048-bit RSA key: 25 rows, 24 of 64 and a
	// 52-character last row, exactly the issue's probe shape.
	rows := pemParityFakeRows(t, 1190, 64)
	if len(rows) != 25 || len(rows[0]) != 64 || len(rows[len(rows)-1]) != 52 {
		t.Fatalf("fixture shape changed: %d rows, first %d, last %d",
			len(rows), len(rows[0]), len(rows[len(rows)-1]))
	}

	plain := "$ cat key.pem\n" + beginRSA + "\n" + encHeaders + "\n\n" +
		strings.Join(rows, "\n") + "\n"
	wantPlain := "$ cat key.pem\n" + r + "\n"
	if got := agentobs.RedactString(plain); got != wantPlain {
		t.Fatalf("plain encrypted PEM:\n got: %q\nwant: %q", got, wantPlain)
	}
	assertNoRowsSurvive(t, agentobs.RedactString(plain), rows...)

	// A deliberately short padded last ciphertext row after the prelude.
	small := pemParityFakeRows(t, 121, 64)
	shortLast := beginRSA + "\n" + encHeaders + "\n\n" +
		small[0] + "\n" + small[1] + "\nab=="
	if got := agentobs.RedactString(shortLast); got != r {
		t.Fatalf("short last ciphertext row:\n got: %q\nwant: %q", got, r)
	}
	assertNoRowsSurvive(t, agentobs.RedactString(shortLast), small[0], small[1], "ab==")

	// Ten body rows behind each gutter, armor headers and the blank line too.
	gutterLines := append([]string{beginRSA, "Proc-Type: 4,ENCRYPTED",
		"DEK-Info: AES-128-CBC,0123456789ABCDEF0123456789ABCDEF", ""}, rows[:10]...)

	boxed := pemWrapBox(append([]string{"$ cat key.pem"}, gutterLines...)...)
	if got := agentobs.RedactString(boxed); got != "│ $ cat key.pem │\n│ "+r {
		t.Fatalf("box gutter encrypted PEM:\n got: %q\nwant: %q", got, "│ $ cat key.pem │\n│ "+r)
	}
	assertNoRowsSurvive(t, agentobs.RedactString(boxed), rows[:10]...)

	numbered := pemWrapLineNumbers(gutterLines...)
	if got := agentobs.RedactString(numbered); got != "     1→"+r {
		t.Fatalf("line-number gutter encrypted PEM:\n got: %q\nwant: %q", got, "     1→"+r)
	}
	assertNoRowsSurvive(t, agentobs.RedactString(numbered), rows[:10]...)

	diffed := pemWrapDiffRemoved(gutterLines...)
	if got := agentobs.RedactString(diffed); got != "-"+r {
		t.Fatalf("diff gutter encrypted PEM:\n got: %q\nwant: %q", got, "-"+r)
	}
	assertNoRowsSurvive(t, agentobs.RedactString(diffed), rows[:10]...)
}

// Issue #29 gap 1: key tokens joined onto a lone END marker's own line by
// `paste -sd ' ' -` (64+36 and 40+20 shapes), with a non-key line above, go
// with the END marker while the line above stays.
func TestRedactPEMIssue29Gap1EndLineTokens(t *testing.T) {
	r := agentobs.Redacted
	const endRSA = "-----END RSA PRIVATE KEY-----"
	rows121 := pemParityFakeRows(t, 121, 64)
	full, next, last36 := rows121[0], rows121[1], rows121[2]
	tok40 := pemParityFakeRows(t, 30, 100)[0]
	tok20 := pemParityFakeRows(t, 15, 100)[0]
	if len(full) != 64 || len(last36) != 36 || len(tok40) != 40 || len(tok20) != 20 {
		t.Fatalf("token lengths: %d %d %d %d", len(full), len(last36), len(tok40), len(tok20))
	}

	cases := []struct {
		name string
		in   string
		want string
		rows []string
	}{
		{
			name: "64+36 paste with command above",
			in:   "tail -n 3 key.pem | paste -sd ' ' -\n" + full + " " + last36 + " " + endRSA,
			want: "tail -n 3 key.pem | paste -sd ' ' -\n" + r,
			rows: []string{full, last36},
		},
		{
			name: "40+20 paste with command above",
			in:   "tail -n 3 key.pem | paste -sd ' ' -\n" + tok40 + " " + tok20 + " " + endRSA,
			want: "tail -n 3 key.pem | paste -sd ' ' -\n" + r,
			rows: []string{tok40, tok20},
		},
		{
			name: "64+64+36 with Done above",
			in:   "Done\n" + full + " " + next + " " + last36 + " " + endRSA,
			want: "Done\n" + r,
			rows: []string{full, next, last36},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := agentobs.RedactString(tc.in)
			if got != tc.want {
				t.Fatalf("got %q\nwant %q", got, tc.want)
			}
			assertNoRowsSurvive(t, got, tc.rows...)
			if twice := agentobs.RedactString(got); twice != got {
				t.Fatalf("not idempotent:\nonce:  %q\ntwice: %q", got, twice)
			}
		})
	}
}

// Issue #29 gap 2: an OpenPGP CRC-24 checksum line (`=` plus exactly four
// unpadded base64 digits) directly above a lone `PRIVATE KEY BLOCK` END is
// stepped over, so the short last payload row is redacted. Malformed
// checksum shapes stay.
func TestRedactPEMIssue29Gap2OpenPGPChecksum(t *testing.T) {
	r := agentobs.Redacted
	const endPGP = "-----END PGP PRIVATE KEY BLOCK-----"
	const endRSA = "-----END RSA PRIVATE KEY-----"
	rows := pemParityFakeRows(t, 121, 64)
	full := rows[0]

	cases := []struct {
		name string
		in   string
		want string
	}{
		{"crc with full and short last", "Done\n" + full + "\nQQ==\n=HCeX\n" + endPGP, "Done\n" + r},
		{"crc digits 2026", "Done\nQQ==\n=2026\n" + endPGP, "Done\n" + r},
		{"crc with plus slash", "Done\nQQ==\n=HC+/\n" + endPGP, "Done\n" + r},
		{"crc in prose line", "Deployment\n=HCeX\nA PGP key ends with " + endPGP + " here.",
			"Deployment\n=HCeX\nA PGP key ends with " + r + " here."},
		{"three crc chars is not checksum", "Done\n=abc\n" + endPGP, "Done\n=abc\n" + r},
		{"five crc chars is not checksum", "Done\n=HCeXY\n" + endPGP, "Done\n=HCeXY\n" + r},
		{"space after equals is not checksum", "Done\n= 2026\n" + endPGP, "Done\n= 2026\n" + r},
		{"padded equals is not checksum", "Deployment\nOK\n=QUI=\nA PGP key ends with " + endPGP + " here.",
			"Deployment\nOK\n=QUI=\nA PGP key ends with " + r + " here."},
		{"double padded is not checksum", "Deployment\nOK\n=QQ==\nA PGP key ends with " + endPGP + " here.",
			"Deployment\nOK\n=QQ==\nA PGP key ends with " + r + " here."},
		{"crc above RSA END is not stepped", "Done\n=2026\n" + endRSA, "Done\n=2026\n" + r},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := agentobs.RedactString(tc.in); got != tc.want {
				t.Fatalf("got %q\nwant %q", got, tc.want)
			}
		})
	}
}

// Issue #29 gap 3: a lone BEGIN no longer swallows prose on its own line;
// only key tokens beside the marker go. Two or more payload rows below past
// the prose go in a separate cut; a single short row there is not taken.
func TestRedactPEMIssue29Gap3MarkerLineProseAndRuns(t *testing.T) {
	r := agentobs.Redacted
	const beginRSA = "-----BEGIN RSA PRIVATE KEY-----"
	const endRSA = "-----END RSA PRIVATE KEY-----"
	rows := pemParityFakeRows(t, 121, 64)
	full, next, last := rows[0], rows[1], rows[2]

	cases := []struct {
		name string
		in   string
		want string
	}{
		{"begin plus prose", beginRSA + " and more", r + " and more"},
		{"begin plus parenthesized note", beginRSA + " (PKCS#1)", r + " (PKCS#1)"},
		{"end inside prose", "An RSA key ends with " + endRSA + " here.",
			"An RSA key ends with " + r + " here."},
		{"full token beside begin", beginRSA + " AKj34G==", r},
		{"short padded token beside end", "AKj34G== " + endRSA, r},
		{"three rows below prose in separate cut",
			beginRSA + " # mine\n" + full + "\n" + next + "\n" + last + "\nnext line",
			r + " # mine\n" + r + "\nnext line"},
		{"full plus short last below prose",
			beginRSA + " # mine\n" + full + "\nQQ==\nnext line",
			r + " # mine\n" + r + "\nnext line"},
		{"single short row below prose stays",
			beginRSA + " # mine\nQQ==\nnext line",
			r + " # mine\nQQ==\nnext line"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := agentobs.RedactString(tc.in)
			if got != tc.want {
				t.Fatalf("got %q\nwant %q", got, tc.want)
			}
			if twice := agentobs.RedactString(got); twice != got {
				t.Fatalf("not idempotent:\nonce:  %q\ntwice: %q", got, twice)
			}
		})
	}

	// The multi-row separate cut must not leave any generated row behind.
	multi := beginRSA + " # mine\n" + full + "\n" + next + "\n" + last + "\nnext line"
	assertNoRowsSurvive(t, agentobs.RedactString(multi), full, next, last)
}

// Issue #29 gap 4: a unified-diff removed key carries one glued '-' gutter on
// every line. Lone BEGIN, lone END and markerless middle-row views (no pair
// of markers in the text) must all lose the key rows.
func TestRedactPEMIssue29Gap4UnifiedDiffRemoved(t *testing.T) {
	r := agentobs.Redacted
	const beginRSA = "-----BEGIN RSA PRIVATE KEY-----"
	const endRSA = "-----END RSA PRIVATE KEY-----"
	rows121 := pemParityFakeRows(t, 121, 64)
	full, next, last := rows121[0], rows121[1], rows121[2]
	rows1190 := pemParityFakeRows(t, 1190, 64)

	// Lone BEGIN in a removed diff hunk: the BEGIN line's own glued '-' stays
	// as the diff gutter; marker and rows collapse behind one Redacted.
	diffBegin := pemWrapDiffRemoved(beginRSA, full, next, last)
	if got := agentobs.RedactString(diffBegin); got != "-"+r {
		t.Fatalf("diff lone BEGIN:\n got: %q\nwant: %q", got, "-"+r)
	}
	assertNoRowsSurvive(t, agentobs.RedactString(diffBegin), full, next, last)

	// Lone END in a removed diff hunk: rows above and the END marker go whole.
	diffEnd := pemWrapDiffRemoved(full, next, last, endRSA)
	if got := agentobs.RedactString(diffEnd); got != r {
		t.Fatalf("diff lone END:\n got: %q\nwant: %q", got, r)
	}
	assertNoRowsSurvive(t, agentobs.RedactString(diffEnd), full, next, last)

	// Markerless middle read of a removed diff: three full 64-char mixed-case
	// rows are stray key rows; the newline separators survive.
	middle := pemWrapDiffRemoved(rows1190[0], rows1190[1], rows1190[2])
	if got := agentobs.RedactString(middle); got != r+"\n"+r+"\n"+r {
		t.Fatalf("diff markerless middle:\n got: %q\nwant: %q", got, r+"\n"+r+"\n"+r)
	}
	assertNoRowsSurvive(t, agentobs.RedactString(middle), rows1190[0], rows1190[1], rows1190[2])

	// A realistic hunk with an @@ header and a context line keeps the prose
	// and loses only the removed key rows.
	hunk := "@@ -1,6 +1,6 @@\n context line stays\n" +
		pemWrapDiffRemoved(beginRSA, rows1190[0], rows1190[1])
	got := agentobs.RedactString(hunk)
	if !strings.Contains(got, "@@ -1,6 +1,6 @@") || !strings.Contains(got, "context line stays") {
		t.Fatalf("diff hunk prose lost: %q", got)
	}
	assertNoRowsSurvive(t, got, rows1190[0], rows1190[1])
}

// Issue #29 gap 5: a lone OpenPGP BEGIN followed by Version/Comment armor
// headers and a blank line (or a bare blank line) steps the prelude over to
// the body, without END in view; plain and behind gutters. A header block not
// closed by a blank line is not stepped over, so its prose stays.
func TestRedactPEMIssue29Gap5OpenPGPArmorHeaders(t *testing.T) {
	r := agentobs.Redacted
	const beginPGP = "-----BEGIN PGP PRIVATE KEY BLOCK-----"
	rows := pemParityFakeRows(t, 400, 64) // 9 rows, last 24
	headers := "Version: OpenPGP.js v4.10.10\nComment: generated by hash fixture"

	withHeaders := beginPGP + "\n" + headers + "\n\n" + strings.Join(rows, "\n")
	if got := agentobs.RedactString(withHeaders); got != r {
		t.Fatalf("PGP headers + blank:\n got: %q\nwant: %q", got, r)
	}
	assertNoRowsSurvive(t, agentobs.RedactString(withHeaders), rows...)

	bareBlank := beginPGP + "\n\n" + strings.Join(rows, "\n")
	if got := agentobs.RedactString(bareBlank); got != r {
		t.Fatalf("PGP bare blank:\n got: %q\nwant: %q", got, r)
	}
	assertNoRowsSurvive(t, agentobs.RedactString(bareBlank), rows...)

	gutterLines := append([]string{beginPGP,
		"Version: OpenPGP.js v4.10.10", "Comment: generated by hash fixture", ""}, rows[:8]...)
	boxed := pemWrapBox(gutterLines...)
	if got := agentobs.RedactString(boxed); got != "│ "+r {
		t.Fatalf("PGP box gutter:\n got: %q\nwant: %q", got, "│ "+r)
	}
	assertNoRowsSurvive(t, agentobs.RedactString(boxed), rows[:8]...)

	numbered := pemWrapLineNumbers(gutterLines...)
	if got := agentobs.RedactString(numbered); got != "     1→"+r {
		t.Fatalf("PGP line-number gutter:\n got: %q\nwant: %q", got, "     1→"+r)
	}
	assertNoRowsSurvive(t, agentobs.RedactString(numbered), rows[:8]...)

	// Malformed/unclosed header block: no blank line closes it before prose,
	// so the prelude is not stepped over and the header/prose text survives.
	malformed := beginPGP + "\nVersion: OpenPGP.js v4.10\n" +
		"this is ordinary prose after an unclosed header\n"
	wantMalformed := r + "\nVersion: OpenPGP.js v4.10\n" +
		"this is ordinary prose after an unclosed header\n"
	if got := agentobs.RedactString(malformed); got != wantMalformed {
		t.Fatalf("unclosed armor header over-redacted:\n got: %q\nwant: %q", got, wantMalformed)
	}
}

// Markerless long mixed-case base64 rows are still taken anywhere (a key
// whose markers arrived in other reads), while hex digests and short or
// single-case rows stay.
func TestRedactPEMMarkerlessStrayRowsAndHex(t *testing.T) {
	r := agentobs.Redacted
	sha256Hex := "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"
	sha512B64 := "7iaw3Ur350mqGo7jwQrpkj9hiYB3Lkc/iBml1JQODbJ6wYX4oOHV+E+IvIh/1nsUNzLDBMxfqa2Ob1f1ACio/w=="
	cases := []struct {
		name     string
		row      string
		redacted bool
	}{
		{"git SHA hex", "1f9e0c2b7a4d5e6f8091a2b3c4d5e6f708192a3b", false},
		{"sha256 hex", sha256Hex, false},
		{"sha256 hex upper", strings.ToUpper(sha256Hex), false},
		{"44-char base64 digest", "n4bQgYhMfWWaL+qgxVrQFaO/TxsrC4Is0V1sFbDwCgg=", false},
		{"59-char mixed token", strings.Repeat("Ab+/", 14) + "Ab1", false},
		{"60-char mixed token", strings.Repeat("Ab+/", 15), true},
		{"60 chars with padding", strings.Repeat("Ab+/", 14) + "Ab==", true},
		{"88-char base64 sha512", sha512B64, true},
		{"long camelCase identifier", "handleTerminalScreenDeltaRedactionForSplitPrivateKeyBodyRows", true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			in := "before\n" + tc.row + "\nafter"
			want := in
			if tc.redacted {
				want = "before\n" + r + "\nafter"
			}
			if got := agentobs.RedactString(in); got != want {
				t.Fatalf("row %q:\n got: %q\nwant: %q", tc.row, got, want)
			}
		})
	}
}

// R2: the zero-allocation backward scan in rowsAbove must keep the exact
// bottom-up semantics of the former strings.Split indexed walk, including
// the single-line rowsPart, a blank line directly above END, and the
// OpenPGP CRC-24 checksum line (plain, gutter-prefixed, CRLF).
func TestRedactPEMIssue29RowsAboveBackwardScanEdges(t *testing.T) {
	r := agentobs.Redacted
	const endRSA = "-----END RSA PRIVATE KEY-----"
	const endPGP = "-----END PGP PRIVATE KEY BLOCK-----"

	cases := []struct {
		name string
		in   string
		want string
	}{
		// A single short last row is the only rowsPart line: taken as the
		// key's last row (length >= pemLastRowMin at index 0).
		{"single short row above END", "QQ==\n" + endRSA, r},
		// A blank line directly above END is the bottom-most row and stops
		// the upward scan, so the QQ== row above it stays (parity with the
		// Rust rsplit walk).
		{"empty line above END stops scan", "QQ==\n\n" + endRSA, "QQ==\n\n" + r},
		// A lone CRC-24 line directly above a PGP END is stepped over and
		// joins the marker cut even with no payload row.
		{"crc alone above PGP END", "=HCeX\n" + endPGP, r},
		// CRC directly above END with the short last payload row above it.
		{"short last row plus crc", "QQ==\n=HCeX\n" + endPGP, r},
		// CRC behind a line-number gutter is recognized after unnumbered.
		{"gutter prefixed crc alone", "   12→=HCeX\n" + endPGP, r},
		// CRLF line ends: the trailing CR is gutter for the checksum/row
		// tests and raw lengths keep the byte offsets exact.
		{"crlf payload and crc", "Done\r\nQQ==\r\n=HCeX\r\n" + endPGP, "Done\r\n" + r},
		// A non-checksum padded line above a PGP END stays and only the
		// marker goes.
		{"padded non checksum stays", "=QQ==\n" + endPGP, "=QQ==\n" + r},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := agentobs.RedactString(tc.in)
			if got != tc.want {
				t.Fatalf("got %q\nwant %q", got, tc.want)
			}
			if twice := agentobs.RedactString(got); twice != got {
				t.Fatalf("not idempotent:\nonce:  %q\ntwice: %q", got, twice)
			}
		})
	}
}

// R2 scaling guard: thousands of repeated lone markers must be handled in
// linear time with lazy line scans. The pre-R2 code eagerly split the whole
// remaining suffix for every lone BEGIN (and split rowsPart above every
// lone END), which is quadratic in the number of markers/lines.
func TestRedactPEMScalingRepeatedMarkersLinear(t *testing.T) {
	if testing.Short() {
		t.Skip("scaling test skipped in -short mode")
	}
	const beginRSA = "-----BEGIN RSA PRIVATE KEY-----"
	const endRSA = "-----END RSA PRIVATE KEY-----"
	const n = 4000

	beginOnly := strings.Repeat(beginRSA+"\n", n)
	endOnly := strings.Repeat(endRSA+"\n", n)
	// One lone END after thousands of ordinary prefix lines: the backward
	// rowsAbove scan must visit only the last line and break.
	longPrefixEnd := strings.Repeat("ordinary log line that is not a key row\n", n) + endRSA

	for _, tc := range []struct {
		name        string
		in          string
		wantRedacts int
	}{
		{"repeated lone BEGIN", beginOnly, n},
		{"repeated lone END", endOnly, n},
		{"long prefix before lone END", longPrefixEnd, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			start := time.Now()
			got := agentobs.RedactString(tc.in)
			elapsed := time.Since(start)
			t.Logf("%s: input=%d bytes elapsed=%v redacts=%d", tc.name, len(tc.in), elapsed, strings.Count(got, agentobs.Redacted))
			if strings.Contains(got, "PRIVATE KEY-----") {
				t.Fatalf("marker text survived the scaling input")
			}
			if c := strings.Count(got, agentobs.Redacted); c != tc.wantRedacts {
				t.Fatalf("redaction count=%d, want %d", c, tc.wantRedacts)
			}
			if tc.name == "long prefix before lone END" && !strings.HasPrefix(got, strings.Repeat("ordinary log line that is not a key row\n", n)) {
				t.Fatalf("ordinary prefix was not preserved")
			}
			// Generous bound for contended/race CI; the fixed scan is O(n)
			// with only constant work per marker/visited line.
			if elapsed > 30*time.Second {
				t.Fatalf("redaction took %v for %d lines/markers; expected a linear fast scan", elapsed, n)
			}
			if twice := agentobs.RedactString(got); twice != got {
				t.Fatalf("redaction not idempotent at scale")
			}
		})
	}
}

// Issue #46 cache-safety crux: two lone BEGIN markers on ONE line followed
// by exactly ONE key row below. The first marker's own line stops at the
// word "prose" (the first token is too short), so it is beyondText and a
// single below row is ignored (pemKeyRun=2). The second marker has only the
// newline as gutter before the row, so it is beyondGutter and MUST take that
// one row. The zero-row below cache may only be populated after a scan that
// actually counted zero rows; here the first scan counts one, so the second
// marker rescans and redacts the row.
func TestRedactPEMIssue46SameLineTwoBeginsOneRowBelow(t *testing.T) {
	r := agentobs.Redacted
	const beginRSA = "-----BEGIN RSA PRIVATE KEY-----"
	in := "foo " + beginRSA + " prose " + beginRSA + "\nMIIEowIBAAK"
	want := "foo " + r + " prose " + r

	got := agentobs.RedactString(in)
	if got != want {
		t.Fatalf("two same-line BEGINs with one row below:\n got: %q\nwant: %q", got, want)
	}
	if strings.Contains(got, "MIIEowIBAAK") {
		t.Fatalf("the single key row below survived:\n got: %q", got)
	}
	if twice := agentobs.RedactString(got); twice != got {
		t.Fatalf("not idempotent:\nonce:  %q\ntwice: %q", got, twice)
	}
}

// Issue #46 end-to-end shapes for repeated lone markers packed on one line:
// the lazy scanner and the line-end/zero-row caches must keep the exact
// redaction boundaries (marker-only cuts, preserved separators/prose) and
// stay idempotent.
func TestRedactPEMIssue46SameLineRepeatedMarkers(t *testing.T) {
	r := agentobs.Redacted
	const beginRSA = "-----BEGIN RSA PRIVATE KEY-----"
	const endRSA = "-----END RSA PRIVATE KEY-----"
	full := strings.Repeat("A", 64)

	cases := []struct {
		name string
		in   string
		want string
	}{
		{
			name: "two lone BEGIN on one line no newline",
			in:   beginRSA + " " + beginRSA,
			want: r + " " + r,
		},
		{
			name: "three lone BEGIN separated by tabs",
			in:   beginRSA + "\t" + beginRSA + "\t" + beginRSA,
			want: r + "\t" + r + "\t" + r,
		},
		{
			name: "two lone END on one line",
			in:   endRSA + " " + endRSA,
			want: r + " " + r,
		},
		{
			name: "BEGIN with full beside token then another BEGIN",
			in:   beginRSA + " " + full + " " + beginRSA,
			// The first marker takes its full 64-char beside token
			// (far ends at the token); the separating space stays.
			want: r + " " + r,
		},
		{
			name: "two BEGIN one line with zero-row prose below",
			in:   beginRSA + " prose " + beginRSA + "\nordinary prose line with spaces only\n",
			want: r + " prose " + r + "\nordinary prose line with spaces only\n",
		},
		{
			name: "crucial one-row shape with CRLF",
			in:   "foo " + beginRSA + " prose " + beginRSA + "\r\nMIIEowIBAAK\r\n",
			// The second marker's gutter-only line takes the CRLF after the
			// marker and the single row plus its trailing CR into its cut;
			// the final LF after the row survives (same newline boundary as
			// the LF PEM fixtures).
			want: "foo " + r + " prose " + r + "\n",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := agentobs.RedactString(tc.in)
			if got != tc.want {
				t.Fatalf("got %q\nwant %q", got, tc.want)
			}
			if strings.Contains(got, "PRIVATE KEY-----") {
				t.Fatalf("marker text survived: %q", got)
			}
			if twice := agentobs.RedactString(got); twice != got {
				t.Fatalf("not idempotent:\nonce:  %q\ntwice: %q", got, twice)
			}
		})
	}
}

func TestRedactArgvSplitSecretFlags(t *testing.T) {
	cases := []struct {
		name string
		in   []string
		want []string
	}{
		{
			name: "split password and passwd flags",
			in:   []string{"/usr/bin/tool", "--password", "plain-secret-999", "--passwd", "second-secret", "--mode", "fast"},
			want: []string{"/usr/bin/tool", "--password", agentobs.Redacted, "--passwd", agentobs.Redacted, "--mode", "fast"},
		},
		{
			name: "split user colon pass",
			in:   []string{"curl", "-u", "alice:s3cr3tPass", "https://example.com"},
			want: []string{"curl", "-u", "alice:" + agentobs.Redacted, "https://example.com"},
		},
		{
			name: "split generic secret flag and dash-prefixed password",
			in:   []string{"cli", "--api-token", "--weird-tok", "--client-secret", "opaqueClientSec", "--password", "--dash-secret", "--password=--inline-dash"},
			want: []string{"cli", "--api-token", agentobs.Redacted, "--client-secret", agentobs.Redacted, "--password", agentobs.Redacted, "--password=" + agentobs.Redacted},
		},
		{
			name: "mysql and sshpass -p split and inline",
			in:   []string{"mysql", "-pmysqlinline", "-p", "mysqlsplit"},
			want: []string{"mysql", "-p" + agentobs.Redacted, "-p", agentobs.Redacted},
		},
		{
			name: "curl sensitive headers with and without spaces",
			in:   []string{"curl", "-H", "Authorization: CustomOpaqueScheme xyz987", "-H", "X-Access-Token:raw123", "--header=X-Api-Key:raw456", "-HX-Auth-Token:raw789", "-H", "Accept: application/json", "X-Access-Token:opaqueVal99", "https://example.com/a", "host:8080", "token://example.com/path"},
			want: []string{"curl", "-H", "Authorization: " + agentobs.Redacted, "-H", "X-Access-Token:" + agentobs.Redacted, "--header=X-Api-Key:" + agentobs.Redacted, "-HX-Auth-Token:" + agentobs.Redacted, "-H", "Accept: application/json", "X-Access-Token:" + agentobs.Redacted, "https://example.com/a", "host:8080", "token://example.com/path"},
		},
		{
			name: "explicit header slash-slash values and RFC 9110 tchar header names",
			in:   []string{"curl", "-H", "X-Access-Token://opaqueSlash1", "--header=X-Access-Token://opaqueSlash2", "-HX-Access-Token://opaqueSlash3", "-H", "X!Access-Token:bangSecret", "X!Access-Token:bangStandalone"},
			want: []string{"curl", "-H", "X-Access-Token:" + agentobs.Redacted, "--header=X-Access-Token:" + agentobs.Redacted, "-HX-Access-Token:" + agentobs.Redacted, "-H", "X!Access-Token:" + agentobs.Redacted, "X!Access-Token:" + agentobs.Redacted},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := agentobs.RedactArgv(tc.in)
			if len(got) != len(tc.want) {
				t.Fatalf("len mismatch: got %q want %q", got, tc.want)
			}
			for i := range tc.want {
				if got[i] != tc.want[i] {
					t.Fatalf("argv[%d]: got %q want %q (all=%q)", i, got[i], tc.want[i], got)
				}
			}
			twice := agentobs.RedactArgv(got)
			for i := range got {
				if twice[i] != got[i] {
					t.Fatalf("not idempotent at [%d]: once=%q twice=%q", i, got[i], twice[i])
				}
			}
		})
	}
}
