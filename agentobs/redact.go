// Package agentobs collects, fuses, redacts, and pushes local
// `agent.observed` events to `POST /node/v1/agent-events`.
package agentobs

import (
	"bytes"
	"encoding/json"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/thinkseek/spawn-node/proto"
)

// Redacted replaces secret substrings scrubbed at node egress.
const Redacted = "[REDACTED]"

const (
	// MaxSummaryBytes bounds single redacted observation summaries.
	MaxSummaryBytes = 1024
	// MaxMetadataBytes bounds serialized per-event metadata payloads.
	MaxMetadataBytes = 4096
)

// RedactString scrubs API keys, elided sk- keys, PEM private keys, bearer and
// credential headers, URL userinfo passwords, JSON secret fields, credential
// CLI flags, and token/password/key assignments before text leaves the node.
//
// Ported from upstream spawn-core/src/redact.rs with PEM private-key blocks
// and provider prefixes (Slack xox*, GitLab glpat-, Google AIza).
func RedactString(s string) string {
	if s == "" {
		return ""
	}
	out := pemPrivateKeys(s)
	out = prefixedKeys(out)
	out = bearer(out)
	out = headers(out)
	out = userinfo(out)
	out = jsonKeys(out)
	out = flags(out)
	out = assignments(out)
	return out
}

// TruncateUTF8 shortens s from the end to at most maxBytes on a UTF-8 rune boundary.
func TruncateUTF8(s string, maxBytes int) string {
	if maxBytes <= 0 {
		return ""
	}
	if len(s) <= maxBytes {
		return s
	}
	i := maxBytes
	for i > 0 && !utf8.RuneStart(s[i]) {
		i--
	}
	return s[:i]
}

// TailUTF8 keeps the newest tail of s within maxBytes on a UTF-8 rune boundary.
func TailUTF8(s string, maxBytes int) string {
	if maxBytes <= 0 {
		return ""
	}
	if len(s) <= maxBytes {
		return s
	}
	i := len(s) - maxBytes
	for i < len(s) && !utf8.RuneStart(s[i]) {
		i++
	}
	return s[i:]
}

// RedactEvent applies defense-in-depth egress redaction to one AgentEventEntry,
// strips any managed_session_id (control plane authoritative), and bounds sizes.
func RedactEvent(e *proto.AgentEventEntry) {
	if e == nil {
		return
	}
	e.Kind.Detail.ManagedSessionID = nil
	if e.Kind.Detail.Summary != nil {
		redacted := RedactString(*e.Kind.Detail.Summary)
		var clean string
		if e.Kind.Detail.EventKind == "output_delta" {
			clean = TailUTF8(redacted, MaxSummaryBytes)
		} else {
			clean = TruncateUTF8(redacted, MaxSummaryBytes)
		}
		e.Kind.Detail.Summary = &clean
	}
	e.Kind.Detail.Metadata = redactMetadataJSON(e.Kind.Detail.Metadata)
}

func wordByte(b byte) bool {
	return isASCIIAlnum(b) || b == '_' || b == '-'
}

func isASCIIAlnum(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9')
}

func isASCIIAlpha(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z')
}

func isASCIIDigit(b byte) bool {
	return b >= '0' && b <= '9'
}

func isASCIIUpperOrDigit(b byte) bool {
	return (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9')
}

func isASCIISpace(b byte) bool {
	return b == ' ' || b == '\t' || b == '\n' || b == '\r' || b == '\v' || b == '\f'
}

func isASCIIGraphic(b byte) bool {
	return b >= 0x21 && b <= 0x7e
}

// PEM row thresholds, mirrored from spawn-core/src/redact.rs (`private_keys`).
const (
	// pemRowMin is the minimum strict base64 row length next to a lone marker
	// (a PEM body row is 64, an OpenSSH row 70).
	pemRowMin = 8
	// pemLastRowMin is the short last row of a key, padding included (`QQ==`).
	pemLastRowMin = 2
	// pemKeyRun is the minimum run of key rows that goes in its own cut past
	// other text on a lone marker's line; a single word beside prose stays.
	pemKeyRun = 2
	// pemLongRowMin is the markerless mixed-case stray base64 row threshold.
	pemLongRowMin = 60
)

// pemPrivateKeys redacts PEM private keys in one linear pass that copies text
// only from its first change, matching spawn-core's `private_keys`: a whole
// BEGIN...END block goes as one Redacted whatever its label; a marker without
// its pair takes the key tokens beside it and the directional row scans; and
// markerless long mixed-case base64 rows go wherever they are. Every cut is at
// an ASCII byte, so the pieces stay UTF-8.
func pemPrivateKeys(text string) string {
	var out strings.Builder
	copied := 0
	cut := func(start, stop int) {
		out.WriteString(text[copied:start])
		out.WriteString(Redacted)
		copied = stop
	}
	at := 0
	// Once a BEGIN finds no END after it, no later BEGIN looks again.
	endsLeft := true
	// cachedNL is the absolute offset of the end of the line holding the
	// current lone BEGIN (its '\n', or len(text) when the line runs to
	// EOF). Every later lone BEGIN on the same line reuses it, so the
	// newline search is paid once per physical line instead of once per
	// marker (which rescanned the whole remainder for thousands of
	// markers packed on one line).
	cachedNL := -1
	// belowCache memoizes the scan of the region after that line's
	// newline; all lone BEGINs on the same line share the region, so it
	// is scanned at most once per line end regardless of how many key
	// rows lie below (0, 1 or 2+).
	var belowCache belowLineCache
	for {
		start, stop, begins, ok := pemMarker(text, at, []string{"BEGIN ", "END "})
		if !ok {
			break
		}
		var endStop int
		hasEnd := false
		if begins && endsLeft {
			if _, ep, _, eok := pemMarker(text, stop, []string{"END "}); eok {
				endStop = ep
				hasEnd = true
			}
		}
		endsLeft = endsLeft && (!begins || hasEnd)

		// The marker's cut, and the rows' own cut past other text, in order.
		var cuts [2]cutRange
		ncuts := 0
		switch {
		case begins && hasEnd:
			cuts[0] = cutRange{start, endStop}
			cuts[1] = cutRange{endStop, endStop}
			ncuts = 2
		case begins:
			if cachedNL < stop {
				nl := strings.IndexByte(text[stop:], '\n')
				if nl < 0 {
					cachedNL = len(text)
				} else {
					cachedNL = stop + nl
				}
			}
			lineEnd := cachedNL
			inline, beyond := besideMarker(text[stop:lineEnd], false)
			cuts[0] = cutRange{start, stop + inline}
			cuts[1] = cutRange{}
			ncuts = 2
			// beyondEnd closes the key on the marker's own line: never scan
			// the rows below, so N same-line beyondEnd markers stay linear
			// instead of each re-scanning the below block.
			if beyond != beyondEnd {
				// The region below this physical line is identical for every
				// lone BEGIN on the line; scan it at most once per line end.
				var count, rs, re int
				if lineEnd < len(text) {
					count, rs, re = belowCache.scan(text, lineEnd)
				}
				switch beyond {
				case beyondGutter:
					if count > 0 {
						// Gutter-only marker line: the below rows join the
						// marker's contiguous cut, extended to the last row.
						cuts[0] = cutRange{start, lineEnd + 1 + re}
					}
				case beyondText:
					if count >= pemKeyRun {
						// A run of rows past the marker-line prose is its own
						// cut. An armor prelude (rs > 0) is included from the
						// first byte after the line newline; otherwise the cut
						// starts at the body start (lineEnd+1+rs).
						from := lineEnd + 1 + rs
						if rs > 0 {
							from = lineEnd + 1
						}
						cuts[1] = cutRange{from, lineEnd + 1 + re}
					}
				}
			}
		default:
			block := strings.HasSuffix(text[:stop], " BLOCK-----")
			inline, rs, re := rowsAbove(text[at:start], block)
			cuts[0] = cutRange{at + rs, at + re}
			cuts[1] = cutRange{start - inline, stop}
			ncuts = 2
		}
		for i := 0; i < ncuts; i++ {
			from, to := cuts[i].from, cuts[i].to
			if from >= to {
				continue
			}
			strayRows(text, at, from, cut)
			cut(from, to)
			at = to
		}
	}
	strayRows(text, at, len(text), cut)
	if copied == 0 {
		return text
	}
	out.WriteString(text[copied:])
	return out.String()
}

type cutRange struct{ from, to int }

// pemMarker returns the first PEM marker from `from` whose word is one of
// words ("BEGIN " or "END "): its byte start and stop, and whether it begins a
// key. Its label is upper-case letters, digits and spaces ending in
// "PRIVATE KEY" or "PRIVATE KEY BLOCK", immediately followed by the closing
// "-----".
func pemMarker(text string, from int, words []string) (start, stop int, begins bool, ok bool) {
	at := from
	for {
		rel := strings.Index(text[at:], "-----")
		if rel < 0 {
			return 0, 0, false, false
		}
		start = at + rel
		at = start + 1
		after := text[start+5:]
		word := ""
		for _, w := range words {
			if strings.HasPrefix(after, w) {
				word = w
				break
			}
		}
		if word == "" {
			continue
		}
		label := after[len(word):]
		length := 0
		for length < len(label) {
			b := label[length]
			if !(isASCIIUpper(b) || isASCIIDigit(b) || b == ' ') {
				break
			}
			length++
		}
		name := label[:length]
		if !strings.HasSuffix(strings.TrimSuffix(name, " BLOCK"), "PRIVATE KEY") {
			continue
		}
		if !strings.HasPrefix(label[length:], "-----") {
			continue
		}
		stop = len(text) - len(label) + length + 5
		return start, stop, word == "BEGIN ", true
	}
}

// isASCIIUpper reports whether b is an ASCII upper-case letter.
func isASCIIUpper(b byte) bool {
	return b >= 'A' && b <= 'Z'
}

// isGutter reports whether r is one character a TUI draws around a row:
// white space except vertical tab and U+0085 (matching the node's rule), a
// box/bar character (│ ┃ ║ |) or the tool-result hook ⎿.
func isGutter(r rune) bool {
	return (unicode.IsSpace(r) && r != '\v' && r != '\u0085') ||
		r == '│' || r == '┃' || r == '║' || r == '|' || r == '⎿'
}

func trimLeftGutter(s string) string  { return strings.TrimLeftFunc(s, isGutter) }
func trimRightGutter(s string) string { return strings.TrimRightFunc(s, isGutter) }
func trimGutter(s string) string      { return strings.TrimFunc(s, isGutter) }

// unnumbered strips a leading TUI gutter, repeated line-number prefixes
// ("12→", "12:", "12 " as in cat -n/less -N/bat/grep -n), and at most one
// glued unified-diff '-' from a removed line (`-MII…`). Exactly one dash comes
// off: `--flag` and `- prose` keep their leading dash/space and fail the
// strict base64 row test.
func unnumbered(row string) string {
	token := trimLeftGutter(row)
	for {
		if len(token) == 0 || !isASCIIDigit(token[0]) {
			break
		}
		rest := token[1:]
		rest = strings.TrimLeft(rest, "0123456789")
		r, size := utf8.DecodeRuneInString(rest)
		if r != '→' && r != ':' && !isGutter(r) {
			break
		}
		rest = rest[size:]
		token = trimLeftGutter(rest)
	}
	return strings.TrimPrefix(token, "-")
}

// isBase64Digit reports whether b is a strict base64 alphabet byte
// (A-Za-z0-9+/); padding '=' is handled separately.
func isBase64Digit(b byte) bool {
	return isASCIIAlnum(b) || b == '+' || b == '/'
}

// bareBase64 returns token unchanged when it is a non-empty run of strict
// base64 characters followed by at most two '=' padding bytes; otherwise it
// returns "".
func bareBase64(token string) string {
	data := strings.TrimRight(token, "=")
	if data == "" || len(token)-len(data) > 2 {
		return ""
	}
	for i := 0; i < len(data); i++ {
		if !isBase64Digit(data[i]) {
			return ""
		}
	}
	return token
}

// keyRow returns the strict base64 token a whole row holds once its right
// gutter and leading gutter/line-number/diff dash are off, or "".
func keyRow(row string) string {
	return bareBase64(unnumbered(trimRightGutter(row)))
}

// armorHeader reports whether line is a PEM/OpenPGP armor header (`Name:
// value`) with an RFC-style name: an ASCII letter first, then ASCII letters,
// digits or '-'. A terminal gutter, line number or diff '-' comes off first.
// The value is not inspected; a header block is stepped over only when a blank
// line closes it and key rows follow.
func armorHeader(line string) bool {
	line = unnumbered(trimRightGutter(line))
	name, _, ok := strings.Cut(line, ":")
	if !ok || name == "" || !isASCIIAlpha(name[0]) {
		return false
	}
	for i := 0; i < len(name); i++ {
		b := name[i]
		if !isASCIIAlnum(b) && b != '-' {
			return false
		}
	}
	return true
}

// armorBodyStart returns the offset in afterNL where the base64 body starts
// after the armor prelude immediately following a lone BEGIN marker's own
// line; afterNL is the text strictly after that line's '\n' (text[lineEnd+1:]).
// The prelude is zero or more armorHeader lines followed by exactly one blank
// line (a bare blank line is the zero-header case). It returns (0, false)
// when the first line is a key row or other text, or when header lines are
// not closed by a blank line: a malformed prelude is not stepped over so it
// cannot over-redact prose.
func armorBodyStart(afterNL string) (int, bool) {
	offset := 0
	// SplitSeq yields lines lazily: the scan returns at the first
	// non-header/blank line, so a huge remaining suffix is never split
	// into a full []string up front.
	for line := range strings.SplitSeq(afterNL, "\n") {
		start := offset
		end := start + len(line)
		if armorHeader(line) {
			offset = end + 1
			continue
		}
		if trimGutter(unnumbered(line)) == "" {
			return min(end+1, len(afterNL)), true
		}
		return 0, false
	}
	return 0, false
}

// pemBeyond classifies what a lone marker's own line holds past the key tokens
// beside it.
type pemBeyond int

const (
	beyondGutter pemBeyond = iota // gutter alone: rows join the marker's cut
	beyondText                    // other text stays; rows need a run of 2+
	beyondEnd                     // the key's short last token ends the key
)

// markerTokenDelim reports whether b is one of the exact separators the
// marker-line token scan splits on: ASCII space, tab or CR, matching the
// Rust `split([' ', '\t', '\r'])` rule. Other white space (vertical tab,
// U+0085, ...) is not a separator and stays inside a token.
func markerTokenDelim(b byte) bool {
	return b == ' ' || b == '\t' || b == '\r'
}

// isOnlyGutter reports whether every rune of s is a TUI gutter rune (see
// isGutter). It decodes runes lazily and returns false on the very first
// non-gutter rune, so classifying the remainder of a long marker line whose
// first token is prose costs only the leading gutter runes plus that first
// rune instead of trimming and scanning the whole remainder.
func isOnlyGutter(s string) bool {
	for len(s) > 0 {
		r, size := utf8.DecodeRuneInString(s)
		if !isGutter(r) {
			return false
		}
		s = s[size:]
	}
	return true
}

// prevBackwardToken returns the next non-empty token strictly to the left of
// byte boundary right in line: it skips marker delimiters immediately left
// of right, then walks back over the token's non-delimiter bytes. The token
// span is [start, end) with end <= right; ok is false when no token remains.
// It allocates nothing.
func prevBackwardToken(line string, right int) (start, end int, length int, ok bool) {
	e := right
	for e > 0 && markerTokenDelim(line[e-1]) {
		e--
	}
	if e == 0 {
		return 0, 0, 0, false
	}
	s := e
	for s > 0 && !markerTokenDelim(line[s-1]) {
		s--
	}
	return s, e, len(bareBase64(line[s:e])), true
}

// besideMarker inspects the tokens on a lone marker's own line, counted from
// the marker outward (END: right-to-left; BEGIN: left-to-right), and returns
// the byte distance `far` the marker's cut takes of the line and what lies
// past the taken tokens. Tokens are bare strict base64; full tokens need
// pemRowMin characters, and the key's short last token (>= pemLastRowMin) is
// taken only next to a full one (touching END, or after BEGIN's full run).
//
// The scan is lazy and allocation-free: it walks token spans directly over
// the line's bytes and stops at the first rejected token, so thousands of
// markers packed on one line never split the line or allocate a token slice
// per marker.
func besideMarker(line string, beforeEnd bool) (far int, beyond pemBeyond) {
	if beforeEnd {
		// Offsets are measured leftward from the right end touching END, so
		// stripping a left-side gutter/line number is safe.
		line = unnumbered(line)
		return besideMarkerBackward(line)
	}
	return besideMarkerForward(line)
}

// classifyMarkerRest classifies the line prefix left outside the taken run:
// gutter alone joins the marker's cut; any other rune means prose stays.
func classifyMarkerRest(rest string) pemBeyond {
	if isOnlyGutter(rest) {
		return beyondGutter
	}
	return beyondText
}

// besideMarkerForward is the BEGIN direction: tokens run left-to-right from
// the marker stop. It consumes the leading run of full (>= pemRowMin)
// base64 tokens. The first token shorter than pemRowMin stops the run; when
// at least one full token was taken and that rejected token still reaches
// pemLastRowMin it is the key's padded short last row and the key ends
// (beyondEnd). Otherwise the scan stops immediately at that first rejected
// token.
func besideMarkerForward(line string) (far int, beyond pemBeyond) {
	i := 0
	taken := 0
	for {
		for i < len(line) && markerTokenDelim(line[i]) {
			i++
		}
		if i >= len(line) {
			break
		}
		tokStart := i
		for i < len(line) && !markerTokenDelim(line[i]) {
			i++
		}
		tokenLen := len(bareBase64(line[tokStart:i]))
		if tokenLen < pemRowMin {
			if taken > 0 && tokenLen >= pemLastRowMin {
				return i, beyondEnd
			}
			break
		}
		taken++
		far = i
	}
	return far, classifyMarkerRest(line[far:])
}

// besideMarkerBackward is the END direction: tokens run right-to-left from
// the line end that touches the END marker. The rightmost token may be the
// key's short last row (>= pemLastRowMin) only when the next token to its
// left is a full row (>= pemRowMin); otherwise the scan consumes the
// right-to-left run of full tokens starting at the rightmost token. `far` is
// the byte distance from len(line) to the start of the leftmost taken token
// (0 when nothing is taken), i.e. how many line bytes the marker cut extends
// leftward.
func besideMarkerBackward(line string) (far int, beyond pemBeyond) {
	n := len(line)
	t0Start, _, l0, ok0 := prevBackwardToken(line, n)
	if !ok0 {
		// Empty line or only exact separator bytes: every rune is gutter.
		return 0, beyondGutter
	}

	// The short-last rule touching END: T0 (rightmost) may be short only if
	// T1 (the next token left) is a full row.
	if l0 >= pemLastRowMin {
		if _, _, l1, ok1 := prevBackwardToken(line, t0Start); ok1 && l1 >= pemRowMin {
			leftmostStart := t0Start
			cur := t0Start
			for {
				s, _, l, ok := prevBackwardToken(line, cur)
				if !ok || l < pemRowMin {
					break
				}
				leftmostStart = s
				cur = s
			}
			far = n - leftmostStart
			return far, classifyMarkerRest(line[:leftmostStart])
		}
	}

	// Plain right-to-left run of full tokens starting at T0.
	if l0 >= pemRowMin {
		leftmostStart := t0Start
		cur := t0Start
		for {
			s, _, l, ok := prevBackwardToken(line, cur)
			if !ok || l < pemRowMin {
				break
			}
			leftmostStart = s
			cur = s
		}
		far = n - leftmostStart
		return far, classifyMarkerRest(line[:leftmostStart])
	}

	// The rightmost token is rejected and the short-touch rule does not
	// apply: nothing is taken and the whole line is the remainder.
	return 0, classifyMarkerRest(line)
}

// belowLineCache memoizes the key-row scan of the region immediately below a
// marker line. Every lone BEGIN packed on the same physical line shares that
// region (text[lineEnd+1:], where lineEnd is the absolute offset of the
// line's '\n'), so the armor-prelude walk and the row loop run at most once
// per line end; markers on later lines use a different lineEnd and rescan.
type belowLineCache struct {
	lineEnd int // absolute '\n' offset of the cached marker line
	count   int // key rows counted in text[lineEnd+1:]
	rs      int // counted-run/body start relative to text[lineEnd+1:]
	re      int // counted-run exclusive end relative to text[lineEnd+1:]
	ready   bool
}

// scan returns the cached below-line scan for lineEnd, running scanRowsBelow
// once on text[lineEnd+1:] when the line end changes. The caller must only
// call it when lineEnd < len(text) (so the suffix slice is in bounds).
func (c *belowLineCache) scan(text string, lineEnd int) (count, rs, re int) {
	if !c.ready || c.lineEnd != lineEnd {
		c.lineEnd = lineEnd
		c.count, c.rs, c.re = scanRowsBelow(text[lineEnd+1:])
		c.ready = true
	}
	return c.count, c.rs, c.re
}

// scanRowsBelow scans the key rows in afterNL, the text strictly after a lone
// BEGIN marker's own line newline. It steps over an armor prelude (headers
// closed by a blank line) and then counts key rows lazily until the first
// rejected row. It returns count and the [rs, re) span of the counted run
// relative to afterNL: rs is the body start (0 when no prelude was stepped
// over) and re is the exclusive end of the last counted row. It allocates no
// slice and is O(len(afterNL) visited) — the loop stops at the first row
// that is not a key row.
func scanRowsBelow(afterNL string) (count, rs, re int) {
	if afterNL == "" {
		return 0, 0, 0
	}
	bodyStart, ok := armorBodyStart(afterNL)
	if !ok {
		bodyStart = 0
	}
	pos := bodyStart
	lastEnd := bodyStart
	// Lazy line iteration: the loop breaks at the first row that is not a
	// key row, so the rest of the suffix is never eagerly split.
	for row := range strings.SplitSeq(afterNL[bodyStart:], "\n") {
		end := pos + len(row)
		length := len(keyRow(row))
		if length >= pemLastRowMin {
			count++
			lastEnd = end
		}
		if length < pemRowMin {
			break
		}
		pos = end + 1
	}
	return count, bodyStart, lastEnd
}

// rowsAbove scans the key rows before a lone END marker, where above is the
// text since the last cut up to the marker start. It returns the marker-cut
// extension (len(line)+taken when gutter-only) and an optional own cut
// [cutStart, cutEnd) relative to above for a run past other text. When isBlock
// (an OpenPGP PRIVATE KEY BLOCK END), an optional `=XXXX` CRC-24 checksum
// line directly above the END is stepped over without counting as a payload
// row.
func rowsAbove(above string, isBlock bool) (inline int, cutStart, cutEnd int) {
	var rowsPart, line string
	hasNL := false
	if i := strings.LastIndexByte(above, '\n'); i >= 0 {
		rowsPart = above[:i]
		line = above[i+1:]
		hasNL = true
	} else {
		rowsPart = ""
		line = above
	}
	inline, beyond := besideMarker(line, true)

	taken := 0
	count := 0
	if hasNL {
		// Walk rowsPart bottom-up without splitting it into a []string:
		// lineEnd is the exclusive end of the current line within
		// rowsPart, and LastIndexByte locates the newline before it. Each
		// consumed line contributes len(row)+1, the newline that follows
		// it (the bottom line's following newline is the split newline in
		// above). The scan stops at the first rejected row, so a long
		// prefix above a lone END costs only the lines it visits.
		lineEnd := len(rowsPart)
		rowIndex := 0
		firstLine := true
		for {
			nl := strings.LastIndexByte(rowsPart[:lineEnd], '\n')
			var row string
			nextEnd := -1
			if nl < 0 {
				row = rowsPart[:lineEnd]
			} else {
				row = rowsPart[nl+1 : lineEnd]
				nextEnd = nl
			}
			if firstLine && isBlock {
				rowTrim := unnumbered(trimRightGutter(row))
				if len(rowTrim) == 5 && rowTrim[0] == '=' && allBase64Digits(rowTrim[1:]) {
					// OpenPGP CRC-24 checksum: stepped over, not a payload row.
					taken += len(row) + 1
					firstLine = false
					if nextEnd < 0 {
						break
					}
					lineEnd = nextEnd
					continue
				}
			}
			firstLine = false
			length := len(keyRow(row))
			if length < pemRowMin && (rowIndex > 0 || inline > 0 || length < pemLastRowMin) {
				break
			}
			taken += len(row) + 1
			count++
			rowIndex++
			if nextEnd < 0 {
				break
			}
			lineEnd = nextEnd
		}
	}
	first := len(above) - len(line) - taken
	switch beyond {
	case beyondGutter:
		if taken > 0 {
			return len(line) + taken, 0, 0
		}
	case beyondText:
		if count >= pemKeyRun {
			return inline, first, first + taken - 1
		}
	}
	return inline, 0, 0
}

// allBase64Digits reports whether s is non-empty and every byte is a strict
// base64 alphabet digit (no padding).
func allBase64Digits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if !isBase64Digit(s[i]) {
			return false
		}
	}
	return true
}

// strayRows hands cut each whole line of text[from:to] that only a key
// explains: a row of pemLongRowMin or more bytes whose stripped base64 token
// is also pemLongRowMin+ and carries both ASCII upper- and lower-case
// letters. Hex digests are single-case and a base64 SHA-256 is 44 chars, so
// they stay.
func strayRows(text string, from, to int, cut func(int, int)) {
	start := from
	for row := range strings.SplitSeq(text[from:to], "\n") {
		token := keyRow(row)
		if len(row) >= pemLongRowMin && len(token) >= pemLongRowMin && hasBothCases(token) {
			cut(start, start+len(row))
		}
		start += len(row) + 1
	}
}

// hasBothCases reports whether token contains at least one ASCII upper-case
// and one ASCII lower-case letter.
func hasBothCases(token string) bool {
	upper, lower := false, false
	for i := 0; i < len(token); i++ {
		switch {
		case isASCIIUpper(token[i]):
			upper = true
		case token[i] >= 'a' && token[i] <= 'z':
			lower = true
		}
		if upper && lower {
			return true
		}
	}
	return false
}

type keyPrefixRule struct {
	prefix string
	minLen int
}

var prefixedKeyRules = []keyPrefixRule{
	{"github_pat_", 20},
	{"ghp_", 20},
	{"gho_", 20},
	{"ghu_", 20},
	{"ghs_", 20},
	{"ghr_", 20},
	{"sk-", 16},
	{"xoxb-", 10},
	{"xoxp-", 10},
	{"xoxa-", 10},
	{"xoxr-", 10},
	{"xoxs-", 10},
	{"glpat-", 12},
	{"AIza", 20},
}

func prefixedKeys(text string) string {
	n := len(text)
	var out []byte
	out = make([]byte, 0, n)
	at := 0
	for at < n {
		boundary := at == 0 || !wordByte(text[at-1])
		if boundary {
			if length := matchPrefixedOrElided(text, at); length > 0 {
				out = append(out, Redacted...)
				at += length
				continue
			}
		}
		out = append(out, text[at])
		at++
	}
	return string(out)
}

func matchPrefixedOrElided(text string, at int) int {
	if el := elidedSKKeyLen(text[at:]); el > 0 {
		return el
	}
	for _, rule := range prefixedKeyRules {
		if strings.HasPrefix(text[at:], rule.prefix) {
			rest := text[at+len(rule.prefix):]
			body := 0
			for body < len(rest) && wordByte(rest[body]) {
				body++
			}
			if body >= rule.minLen {
				return len(rule.prefix) + body
			}
		}
	}
	// AWS access key ID: AKIA + 16 uppercase ASCII letters or digits, with word end.
	if at+20 <= len(text) && strings.HasPrefix(text[at:], "AKIA") {
		ok := true
		for i := 4; i < 20; i++ {
			if !isASCIIUpperOrDigit(text[at+i]) {
				ok = false
				break
			}
		}
		if ok && (at+20 == len(text) || !wordByte(text[at+20])) {
			return 20
		}
	}
	return 0
}

func elidedSKKeyLen(s string) int {
	if !strings.HasPrefix(s, "sk-") {
		return 0
	}
	rest := s[3:]
	head := 0
	for head < len(rest) && wordByte(rest[head]) {
		head++
	}
	if head != 0 && rest[head-1] != '-' {
		return 0
	}
	after := rest[head:]
	dots := 0
	switch {
	case strings.HasPrefix(after, "..."):
		dots = 3
	case strings.HasPrefix(after, "\u2026"):
		dots = len("\u2026")
	default:
		return 0
	}
	tailSrc := after[dots:]
	tail := 0
	for tail < len(tailSrc) && elidedTailByte(tailSrc[tail]) {
		tail++
	}
	if tail < 4 {
		return 0
	}
	return 3 + head + dots + tail
}

func elidedTailByte(b byte) bool {
	return isASCIIGraphic(b) && strings.IndexByte("'\"`,;)]}>", b) < 0
}

func bearer(text string) string {
	n := len(text)
	out := make([]byte, 0, n)
	at := 0
	for at < n {
		boundary := at == 0 || !wordByte(text[at-1])
		if boundary && at+6 <= n && strings.EqualFold(text[at:at+6], "bearer") {
			spaces := 0
			for at+6+spaces < n && (text[at+6+spaces] == ' ' || text[at+6+spaces] == '\t') {
				spaces++
			}
			start := at + 6 + spaces
			token := 0
			for start+token < n {
				c := text[start+token]
				if isASCIIAlnum(c) || strings.IndexByte("-._~+/=_", c) >= 0 {
					token++
				} else {
					break
				}
			}
			if spaces > 0 && token >= 8 {
				out = append(out, text[at:start]...)
				out = append(out, Redacted...)
				at = start + token
				continue
			}
		}
		out = append(out, text[at])
		at++
	}
	return string(out)
}

func valueEnd(s string, start int, stops string) int {
	end := start
	for end < len(s) && !isASCIISpace(s[end]) && strings.IndexByte(stops, s[end]) < 0 {
		end++
	}
	return end
}

func credentialHeader(name string) bool {
	lower := strings.ToLower(name)
	switch lower {
	case "authorization", "proxy-authorization", "cookie", "set-cookie",
		"password", "passwd", "secret", "token",
		"api-key", "api_key", "apikey", "access-token", "access_token",
		"client-secret", "client_secret", "private-key", "private_key":
		return true
	}
	for _, suffix := range []string{
		"-token", "-key", "-secret", "-password",
		"_token", "_key", "_secret", "_password",
	} {
		if strings.HasSuffix(lower, suffix) {
			return true
		}
	}
	return false
}

// obsFoldEnd extends a header line end across RFC 7230 obs-fold continuation
// lines (\r?\n followed by one or more spaces/tabs).
func obsFoldEnd(text string, lineEnd int) int {
	n := len(text)
	end := lineEnd
	for end < n {
		next := -1
		switch {
		case text[end] == '\r':
			if end+1 < n && text[end+1] == '\n' {
				next = end + 2
			}
		case text[end] == '\n':
			next = end + 1
		}
		if next < 0 || next >= n || (text[next] != ' ' && text[next] != '\t') {
			break
		}
		end = next
		for end < n && text[end] != '\r' && text[end] != '\n' {
			end++
		}
	}
	return end
}

func headers(text string) string {
	n := len(text)
	out := make([]byte, 0, n)
	at := 0
	for at < n {
		boundary := at == 0 || !wordByte(text[at-1])
		nameLen := 0
		for at+nameLen < n && (isASCIIAlnum(text[at+nameLen]) || text[at+nameLen] == '-' || text[at+nameLen] == '_') {
			nameLen++
		}
		isJSONQuotedKey := at > 0 && text[at-1] == '"' && at+nameLen < n && text[at+nameLen] == '"'
		if boundary && !isJSONQuotedKey && nameLen > 0 && text[at] != '-' && credentialHeader(text[at:at+nameLen]) {
			start := at + nameLen
			for start < n && strings.IndexByte(" \t\"'", text[start]) >= 0 {
				start++
			}
			var sep byte
			if start < n {
				sep = text[start]
			}
			if sep == '=' || sep == ':' {
				start++
				var genericQuote byte
				for start < n && strings.IndexByte(" \t\"'", text[start]) >= 0 {
					if text[start] == '"' || text[start] == '\'' {
						genericQuote = text[start]
					}
					start++
				}
				lowerName := strings.ToLower(text[at : at+nameLen])
				if lowerName == "cookie" || lowerName == "set-cookie" {
					end := start
					for end < n && text[end] != '\n' && text[end] != '\r' && strings.IndexByte("\"'}", text[end]) < 0 {
						end++
					}
					rawEnd := end
					for end > start && (text[end-1] == ' ' || text[end-1] == '\t') {
						end--
					}
					if rawEnd > start && rawEnd < n && (text[rawEnd] == '\r' || text[rawEnd] == '\n') {
						if folded := obsFoldEnd(text, rawEnd); folded > rawEnd {
							end = folded
						}
					}
					if end > start && text[start:end] != Redacted {
						out = append(out, text[at:start]...)
						out = append(out, Redacted...)
						at = end
						continue
					}
				} else {
					// Preserve auth scheme word (e.g. `Basic ` or `token `) only on Authorization headers.
					quoted := false
					var quote byte
					if sep == ':' && (lowerName == "authorization" || lowerName == "proxy-authorization") {
						word := 0
						for start+word < n && isASCIIAlpha(text[start+word]) {
							word++
						}
						spaces := 0
						for start+word+spaces < n && (text[start+word+spaces] == ' ' || text[start+word+spaces] == '\t') {
							spaces++
						}
						next := start + word + spaces
						if word > 0 && spaces > 0 && next < n {
							switch {
							case text[next] == '"' || text[next] == '\'':
								quoted, quote = true, text[next]
								start = next + 1
							case !isASCIISpace(text[next]):
								start = next
							}
						}
					}
					if !quoted && genericQuote != 0 {
						quoted, quote = true, genericQuote
					}
					end := start
					if quoted {
						for end < n && text[end] != quote && text[end] != '\r' && text[end] != '\n' {
							if text[end] == '\\' {
								if end += 2; end > n {
									end = n
								}
								continue
							}
							end++
						}
					} else {
						end = valueEndEscaped(text, start, "\"',;}&")
					}
					probe := end
					if quoted && end < n && text[end] == quote {
						probe = end + 1
					}
					for probe < n && (text[probe] == ' ' || text[probe] == '\t') {
						probe++
					}
					if probe > start && probe < n && (text[probe] == '\r' || text[probe] == '\n') {
						if folded := obsFoldEnd(text, probe); folded > end && (!quoted || folded > probe) {
							end = folded
						}
					}
					if end > start && text[start:end] != Redacted {
						out = append(out, text[at:start]...)
						out = append(out, Redacted...)
						at = end
						continue
					}
				}
			}
		}
		step := nameLen
		if step < 1 {
			step = 1
		}
		out = append(out, text[at:at+step]...)
		at += step
	}
	return string(out)
}

func userinfo(text string) string {
	n := len(text)
	out := make([]byte, 0, n)
	at := 0
	for at < n {
		sepLen := 0
		switch {
		case strings.HasPrefix(text[at:], "://"):
			sepLen = 3
		case at+1 < n && text[at] == '/' && text[at+1] == '/' && (at == 0 || !wordByte(text[at-1])):
			sepLen = 2
		}
		if sepLen > 0 {
			start := at + sepLen
			end := start
			for end < n && !isASCIISpace(text[end]) && strings.IndexByte("?#\"'<>`", text[end]) < 0 {
				end++
			}
			token := text[start:end]
			lastAt := strings.LastIndexByte(token, '@')
			if lastAt < 0 {
				// Copy the whole token once when it holds no userinfo.
				out = append(out, text[at:end]...)
				at = end
				continue
			}
			out = append(out, text[at:start]...)
			segStart := 0
			for i := 0; i < lastAt; {
				sep := 0
				switch {
				case token[i] == ':' && i+2 < len(token) && token[i+1] == '/' && token[i+2] == '/':
					sep = 3
				case token[i] == '/' && i+1 < len(token) && token[i+1] == '/' && (i == 0 || !wordByte(token[i-1])):
					sep = 2
				}
				if sep == 0 {
					i++
					continue
				}
				out = redactUserinfoSegment(out, token[segStart:i])
				out = append(out, token[i:i+sep]...)
				i += sep
				segStart = i
			}
			out = redactUserinfoSegment(out, token[segStart:])
			at = end
			continue
		}
		out = append(out, text[at])
		at++
	}
	return string(out)
}

func isPort(afterColon string) bool {
	digits := 0
	for digits < len(afterColon) && isASCIIDigit(afterColon[digits]) {
		digits++
	}
	return digits > 0 && (digits == len(afterColon) || afterColon[digits] == '/')
}

func secretName(name string) bool {
	upper := strings.ToUpper(name)
	for _, suffix := range []string{"TOKEN", "SECRET", "KEY", "AUTH", "AUTHORIZATION", "CREDENTIALS", "COOKIE"} {
		if strings.HasSuffix(upper, suffix) {
			return true
		}
	}
	for _, sub := range []string{"PASS", "PWD"} {
		if strings.Contains(upper, sub) {
			return true
		}
	}
	return false
}

const (
	maxJSONContainerDepth = 128
	maxJSONContainerScan  = 1 << 20
)

// balancedJSONValueEnd returns the index just past the balanced JSON array or
// object starting at start, skipping string literals and escapes. ok is false
// when the delimiter is unbalanced or unterminated, or when the scan would
// exceed the depth or byte cap.
func balancedJSONValueEnd(text string, start int) (int, bool) {
	stack := make([]byte, 0, 8)
	limit := start + maxJSONContainerScan
	if limit > len(text) {
		limit = len(text)
	}
	for i := start; i < limit; i++ {
		switch text[i] {
		case '"':
			j := i + 1
			for j < limit {
				if text[j] == '\\' {
					j += 2
					continue
				}
				if text[j] == '"' {
					break
				}
				j++
			}
			if j >= limit {
				return 0, false
			}
			i = j
		case '[', '{':
			if len(stack) >= maxJSONContainerDepth {
				return 0, false
			}
			stack = append(stack, text[i])
		case ']', '}':
			if len(stack) == 0 {
				return 0, false
			}
			open := stack[len(stack)-1]
			if (open == '[' && text[i] != ']') || (open == '{' && text[i] != '}') {
				return 0, false
			}
			stack = stack[:len(stack)-1]
			if len(stack) == 0 {
				return i + 1, true
			}
		}
	}
	return 0, false
}

// redactJSONContainerStrings replaces every string value inside a JSON array
// or object with Redacted while preserving keys, structure, and validity. It
// returns segment unchanged (without allocating) when there is nothing to cut.
func redactJSONContainerStrings(segment string) string {
	var b strings.Builder
	copied, changed := 0, false
	for i := 0; i < len(segment); {
		if segment[i] != '"' {
			i++
			continue
		}
		j := i + 1
		for j < len(segment) {
			if segment[j] == '\\' {
				j += 2
				continue
			}
			if segment[j] == '"' {
				break
			}
			j++
		}
		if j >= len(segment) {
			break
		}
		content := segment[i+1 : j]
		next := j + 1
		for next < len(segment) && isASCIISpace(segment[next]) {
			next++
		}
		isKey := next < len(segment) && segment[next] == ':'
		if !isKey && content != "" && content != Redacted {
			if !changed {
				b.Grow(len(segment))
				changed = true
			}
			b.WriteString(segment[copied:i])
			b.WriteByte('"')
			b.WriteString(Redacted)
			b.WriteByte('"')
			copied = j + 1
		}
		i = j + 1
	}
	if !changed {
		return segment
	}
	b.WriteString(segment[copied:])
	return b.String()
}

func jsonKeys(text string) string {
	n := len(text)
	out := make([]byte, 0, n)
	at := 0
	for at < n {
		if text[at] == '"' {
			nameLen := 0
			for at+1+nameLen < n && (isASCIIAlnum(text[at+1+nameLen]) || text[at+1+nameLen] == '_' || text[at+1+nameLen] == '-') {
				nameLen++
			}
			closeQ := at + 1 + nameLen
			if nameLen > 0 && closeQ < n && text[closeQ] == '"' && secretName(text[at+1:closeQ]) {
				start := closeQ + 1
				for start < n && isASCIISpace(text[start]) {
					start++
				}
				if start < n && text[start] == ':' {
					start++
					for start < n && isASCIISpace(text[start]) {
						start++
					}
					if start < n && text[start] == '"' {
						value := start + 1
						end := value
						for end < n && text[end] != '"' {
							if text[end] == '\\' {
								end += 2
							} else {
								end++
							}
						}
						if end > n {
							end = n
						}
						if end > value && text[value:end] != Redacted {
							out = append(out, text[at:value]...)
							out = append(out, Redacted...)
							at = end
							continue
						}
					} else if start < n && (text[start] == '[' || text[start] == '{') {
						end, ok := balancedJSONValueEnd(text, start)
						if !ok {
							// Unbalanced/truncated container: conservatively redact
							// strings in the remaining suffix and advance past it
							// so no suffix is ever rescanned per key (O(N)).
							end = n
						}
						clean := redactJSONContainerStrings(text[start:end])
						out = append(out, text[at:start]...)
						out = append(out, clean...)
						at = end
						continue
					}
				}
			}
		}
		out = append(out, text[at])
		at++
	}
	return string(out)
}

func tokenEnd(s string, start int) int {
	return valueEnd(s, start, "\"';&|")
}

func flags(text string) string {
	n := len(text)
	lower := strings.ToLower(text)
	out := make([]byte, 0, n)
	at := 0
	lineStart := 0
	lineChecked := 0
	lineMySQL := false
	for at < n {
		if text[at] == '\n' {
			lineStart = at + 1
			lineChecked = lineStart
			lineMySQL = false
		}
		boundary := at == 0 || isASCIISpace(text[at-1])
		if boundary && text[at] == '-' {
			flagLen := 0
			for at+flagLen < n && !isASCIISpace(text[at+flagLen]) && text[at+flagLen] != '=' {
				flagLen++
			}
			flag := text[at : at+flagLen]
			line := lower[lineStart:at]
			nextVal := func(from int) (int, int, bool) {
				gap := 0
				for from+gap < n && (text[from+gap] == ' ' || text[from+gap] == '=') {
					gap++
				}
				if gap == 0 {
					return 0, 0, false
				}
				start := from + gap
				quoted := start < n && strings.IndexByte("\"'", text[start]) >= 0
				if quoted {
					start++
				}
				// Don't treat a following flag (`--token --help`) as a secret value unless quoted or `=`.
				if !quoted && text[from] != '=' && start < n && text[start] == '-' {
					return 0, 0, false
				}
				end := tokenEnd(text, start)
				if end > start {
					return start, end, true
				}
				return 0, 0, false
			}

			var secStart, secEnd int
			var hasSecret bool
			switch flag {
			case "-u", "--user":
				if vs, ve, ok := nextVal(at + flagLen); ok {
					if colon := strings.IndexByte(text[vs:ve], ':'); colon >= 0 && vs+colon+1 < ve {
						secStart, secEnd, hasSecret = vs+colon+1, ve, true
					}
				}
			case "--password", "--passwd":
				secStart, secEnd, hasSecret = nextVal(at + flagLen)
			case "-p":
				if strings.HasSuffix(strings.TrimRight(line, " \t"), "sshpass") {
					secStart, secEnd, hasSecret = nextVal(at + flagLen)
				}
			default:
				switch {
				case flagLen > 2 && strings.HasPrefix(flag, "-p") && !strings.HasPrefix(flag, "--"):
					// Cache mysql/mariadb presence per line (with overlap for
					// pattern boundaries) so repeated -p flags stay O(N).
					if !lineMySQL && lineChecked < at {
						from := max(lineStart, lineChecked-6)
						if seg := lower[from:at]; strings.Contains(seg, "mysql") || strings.Contains(seg, "mariadb") {
							lineMySQL = true
						}
						lineChecked = at
					}
					if lineMySQL {
						secStart, secEnd, hasSecret = at+2, at+flagLen, true
					}
				case flagLen > 2 && strings.HasPrefix(flag, "--"):
					norm := strings.ReplaceAll(flag[2:], "-", "_")
					if secretName(norm) {
						secStart, secEnd, hasSecret = nextVal(at + flagLen)
					}
				}
			}

			if hasSecret && text[secStart:secEnd] != Redacted {
				out = append(out, text[at:secStart]...)
				out = append(out, Redacted...)
				at = secEnd
				continue
			}
		}
		out = append(out, text[at])
		at++
	}
	return string(out)
}

func assignments(text string) string {
	n := len(text)
	out := make([]byte, 0, n)
	at := 0
	for at < n {
		if text[at] == '=' {
			nameStart := at
			for nameStart > 0 && (isASCIIAlnum(text[nameStart-1]) || text[nameStart-1] == '_') {
				nameStart--
			}
			name := text[nameStart:at]
			if len(name) > 0 && secretName(name) {
				var quote byte
				hasQuote := false
				if at+1 < n && (text[at+1] == '"' || text[at+1] == '\'') {
					quote = text[at+1]
					hasQuote = true
				}
				start := at + 1
				if hasQuote {
					start++
				}
				var end int
				if hasQuote {
					end = start
					for end < n && text[end] != quote {
						end++
					}
				} else {
					end = valueEnd(text, start, "\"',;&")
				}
				if end > start && text[start:end] != Redacted {
					out = append(out, text[at:start]...)
					out = append(out, Redacted...)
					at = end
					continue
				}
			}
		}
		out = append(out, text[at])
		at++
	}
	return string(out)
}

func isSensitiveKey(k string) bool {
	upper := strings.ToUpper(k)
	return secretName(upper) || strings.Contains(upper, "DATABASE_URL")
}

func scrubAny(v any, keyHint string) any {
	sensitive := keyHint != "" && isSensitiveKey(keyHint)
	switch tv := v.(type) {
	case map[string]any:
		out := make(map[string]any, len(tv))
		for k, val := range tv {
			hint := k
			if sensitive {
				hint = keyHint
			}
			out[k] = scrubAny(val, hint)
		}
		return out
	case []any:
		out := make([]any, len(tv))
		for i, item := range tv {
			out[i] = scrubAny(item, keyHint)
		}
		return out
	case string:
		if sensitive && tv != "" {
			return Redacted
		}
		return RedactString(tv)
	default:
		return v
	}
}

func redactMetadataJSON(raw json.RawMessage) json.RawMessage {
	if len(bytes.TrimSpace(raw)) == 0 {
		return json.RawMessage(`{}`)
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var parsed any
	if err := dec.Decode(&parsed); err != nil {
		return json.RawMessage(`{}`)
	}
	clean := scrubAny(parsed, "")
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(clean); err != nil {
		return json.RawMessage(`{}`)
	}
	out := bytes.TrimSuffix(b.Bytes(), []byte("\n"))
	if len(out) > MaxMetadataBytes {
		previewBudget := max(MaxMetadataBytes-128, 256)
		preview := TruncateUTF8(string(out), previewBudget)
		var wrapped bytes.Buffer
		wenc := json.NewEncoder(&wrapped)
		wenc.SetEscapeHTML(false)
		if err := wenc.Encode(map[string]any{
			"truncated":      true,
			"original_bytes": len(out),
			"preview":        preview,
		}); err == nil {
			res := bytes.TrimSuffix(wrapped.Bytes(), []byte("\n"))
			if len(res) <= MaxMetadataBytes {
				return json.RawMessage(res)
			}
		}
		return json.RawMessage(`{"truncated":true}`)
	}
	return json.RawMessage(out)
}
