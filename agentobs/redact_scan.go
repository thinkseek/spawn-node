package agentobs

import "strings"

// redactUserinfoSegment copies one URL authority segment after a separator,
// replacing the password of a userinfo credential with Redacted.
func redactUserinfoSegment(out []byte, seg string) []byte {
	atPos, _ := lastUserinfoAt(seg)
	if atPos <= 0 {
		return append(out, seg...)
	}
	colonPos, colonLen := firstUserinfoColon(seg, atPos)
	if colonPos < 0 || strings.ContainsRune(seg[:colonPos], '/') {
		return append(out, seg...)
	}
	pass := seg[colonPos+colonLen : atPos]
	if pass == "" || isPort(pass) || pass == Redacted {
		return append(out, seg...)
	}
	out = append(out, seg[:colonPos+colonLen]...)
	out = append(out, Redacted...)
	return append(out, seg[atPos:]...)
}

// lastUserinfoAt returns the position and length of the last literal '@' or
// percent-encoded '%40' in seg.
func lastUserinfoAt(seg string) (pos, length int) {
	pos, length = -1, 0
	for i := 0; i < len(seg); {
		if seg[i] == '@' {
			pos, length = i, 1
			i++
			continue
		}
		if seg[i] == '%' && i+3 <= len(seg) && seg[i+1] == '4' && seg[i+2] == '0' {
			pos, length = i, 3
			i += 3
			continue
		}
		i++
	}
	return pos, length
}

// firstUserinfoColon returns the position and length of the first literal ':'
// or percent-encoded '%3A' before limit in seg.
func firstUserinfoColon(seg string, limit int) (pos, length int) {
	for i := 0; i < limit; i++ {
		if seg[i] == ':' {
			return i, 1
		}
		if seg[i] == '%' && i+3 <= limit && seg[i+1] == '3' && (seg[i+2] == 'a' || seg[i+2] == 'A') {
			return i, 3
		}
	}
	return -1, 0
}

// tokenScanEnd is unquoted token scanning that skips backslash-escaped bytes.
func tokenScanEnd(s string, start int, stops string) int {
	end := start
	for end < len(s) && !isASCIISpace(s[end]) && strings.IndexByte(stops, s[end]) < 0 {
		if s[end] == '\\' {
			if end += 2; end > len(s) {
				end = len(s)
			}
			continue
		}
		end++
	}
	return end
}

// quotedScanEnd scans from start to the matching unescaped quote (or EOF).
func quotedScanEnd(s string, start int, quote byte) int {
	end := start
	for end < len(s) && s[end] != quote {
		if s[end] == '\\' {
			if end += 2; end > len(s) {
				end = len(s)
			}
			continue
		}
		end++
	}
	return end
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

// isEscapedQuote reports whether the quote at pos is preceded by an odd number
// of backslashes.
func isEscapedQuote(s string, pos int) bool {
	bs := 0
	for i := pos - 1; i >= 0 && s[i] == '\\'; i-- {
		bs++
	}
	return bs%2 == 1
}

// afterLiteralNewline reports whether the bytes before at end a literal "\n"
// escape sequence (as found inside JSON strings).
func afterLiteralNewline(s string, at int) bool {
	if at < 2 || s[at-1] != 'n' {
		return false
	}
	bs := 0
	for i := at - 2; i >= 0 && s[i] == '\\'; i-- {
		bs++
	}
	return bs%2 == 1
}

// unquotedHeaderEnd scans an unquoted header value without honoring backslash
// escapes, but stops before a literal "\n" / "\r" escape separator.
func unquotedHeaderEnd(s string, start int, stops string) int {
	end := start
	for end < len(s) {
		c := s[end]
		if isASCIISpace(c) || strings.IndexByte(stops, c) >= 0 {
			return end
		}
		if c == '\\' && end+1 < len(s) && (s[end+1] == 'n' || s[end+1] == 'r') {
			return end
		}
		end++
	}
	return end
}

// headerFoldEnd extends a header value across an obs-folded continuation line
// when the rest of the current line ends in a fold; otherwise -1.
func headerFoldEnd(text string, from int) int {
	n := len(text)
	i := from
	for i < n && text[i] != '\r' && text[i] != '\n' {
		if text[i] == '\\' && i+1 < n && (text[i+1] == 'n' || text[i+1] == 'r') {
			return -1
		}
		i++
	}
	if i >= n {
		return -1
	}
	if folded := obsFoldEnd(text, i); folded > i {
		return folded
	}
	return -1
}

// cookieQuoteOpener reports whether a quote at pos starts a quoted cookie
// value (at value start or after a cookie separator / whitespace).
func cookieQuoteOpener(text string, pos, start int) bool {
	if pos == start {
		return true
	}
	switch text[pos-1] {
	case ' ', '\t', '=', ';', ',':
		return true
	}
	return false
}

// cookieQuoteEnd returns the position just past the closing quote matching the
// opener at open, honoring backslash escapes and obs-folded continuations.
// It returns 0 when no closing quote is found before a non-fold line end.
func cookieQuoteEnd(text string, open int, quote byte) int {
	n := len(text)
	folded := false
	for i := open + 1; i < n; {
		c := text[i]
		if c == '\\' {
			if i+1 < n {
				i += 2
				continue
			}
			return 0
		}
		if c == quote {
			return i + 1
		}
		if c == '\r' || c == '\n' {
			if next := obsFoldEnd(text, i); next > i {
				folded = true
				i = next
				continue
			}
			if folded {
				return i
			}
			return 0
		}
		i++
	}
	if folded {
		return n
	}
	return 0
}

// cookieValueEnd scans a Cookie / Set-Cookie header value across quoted
// segments (with escapes) and obs-folded continuation lines, stopping before a
// closing JSON brace or JSON string quote.
func cookieValueEnd(text string, start int) int {
	n := len(text)
	i := start
	for i < n {
		c := text[i]
		switch {
		case c == '\r' || c == '\n':
			if folded := obsFoldEnd(text, i); folded > i {
				return folded
			}
			for i > start && (text[i-1] == ' ' || text[i-1] == '\t') {
				i--
			}
			return i
		case c == '\\':
			if i+1 < n && (text[i+1] == 'n' || text[i+1] == 'r') {
				return i
			}
			if i+1 < n {
				i += 2
				continue
			}
			i++
		case c == '}':
			return i
		case c == '"' || c == '\'':
			if !cookieQuoteOpener(text, i, start) {
				if c == '"' {
					return i
				}
				i++
				continue
			}
			if closed := cookieQuoteEnd(text, i, c); closed > i {
				i = closed
				continue
			}
			i++
		default:
			i++
		}
	}
	return i
}

// escapedQuoteClose returns the offset of the closing \" escape for an
// escaped-quoted JSON value starting at start, or -1.
func escapedQuoteClose(text string, start int) int {
	for i := start; i < len(text); i++ {
		if text[i] == '\\' {
			if i+1 < len(text) {
				if text[i+1] == '"' {
					return i
				}
				i++
				continue
			}
			return -1
		}
	}
	return -1
}

// escapedHeaderCut parses the value of an escaped-quote JSON key
// (\"Name\":\"value\") starting after the key's closing \".
func escapedHeaderCut(text string, pos int, lowerName string) (int, int, bool) {
	n := len(text)
	for pos < n && (text[pos] == ' ' || text[pos] == '\t') {
		pos++
	}
	if pos >= n || (text[pos] != ':' && text[pos] != '=') {
		return 0, 0, false
	}
	pos++
	for pos < n && (text[pos] == ' ' || text[pos] == '\t') {
		pos++
	}
	if pos+1 >= n || text[pos] != '\\' || text[pos+1] != '"' {
		return 0, 0, false
	}
	contentStart := pos + 2
	if contentStart >= n {
		return 0, 0, false
	}
	if lowerName == "authorization" || lowerName == "proxy-authorization" {
		word := 0
		for contentStart+word < n && isASCIIAlpha(text[contentStart+word]) {
			word++
		}
		next := contentStart + word
		spaces := 0
		for next+spaces < n && (text[next+spaces] == ' ' || text[next+spaces] == '\t') {
			spaces++
		}
		if word > 0 && spaces > 0 && next+spaces < n && text[next+spaces] != '\\' {
			contentStart = next + spaces
		}
	}
	end := escapedQuoteClose(text, contentStart)
	if end <= contentStart || text[contentStart:end] == Redacted {
		return 0, 0, false
	}
	return contentStart, end, true
}

// bareHeaderCut parses and bounds a normal (unquoted-key) credential header.
func bareHeaderCut(text string, pos int, lowerName string) (int, int, bool) {
	n := len(text)
	start := pos
	for start < n && strings.IndexByte(" \t\"'", text[start]) >= 0 {
		start++
	}
	var sep byte
	if start < n {
		sep = text[start]
	}
	if sep != '=' && sep != ':' {
		return 0, 0, false
	}
	start++
	if lowerName == "cookie" || lowerName == "set-cookie" {
		for start < n && (text[start] == ' ' || text[start] == '\t') {
			start++
		}
		end := cookieValueEnd(text, start)
		if end <= start || text[start:end] == Redacted {
			return 0, 0, false
		}
		return start, end, true
	}
	var genericQuote byte
	for start < n && strings.IndexByte(" \t\"'", text[start]) >= 0 {
		if text[start] == '"' || text[start] == '\'' {
			genericQuote = text[start]
		}
		start++
	}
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
	var end int
	if quoted {
		end = start
		for end < n && text[end] != quote && text[end] != '\r' && text[end] != '\n' {
			if text[end] == '\\' {
				if end += 2; end > n {
					end = n
				}
				continue
			}
			end++
		}
		if end < n && text[end] == quote {
			if folded := headerFoldEnd(text, end+1); folded > end {
				end = folded
			}
		} else if end < n && (text[end] == '\r' || text[end] == '\n') {
			if folded := obsFoldEnd(text, end); folded > end {
				end = folded
			}
		}
	} else {
		end = unquotedHeaderEnd(text, start, "\"',;}&")
		if folded := headerFoldEnd(text, end); folded > end {
			end = folded
		}
	}
	if end > start && text[start:end] != Redacted {
		return start, end, true
	}
	return 0, 0, false
}

func headers(text string) string {
	n := len(text)
	out := make([]byte, 0, n)
	at := 0
	for at < n {
		boundary := at == 0 || !wordByte(text[at-1]) || afterLiteralNewline(text, at)
		nameLen := 0
		for at+nameLen < n && (isASCIIAlnum(text[at+nameLen]) || text[at+nameLen] == '-' || text[at+nameLen] == '_') {
			nameLen++
		}
		if boundary && nameLen > 0 && text[at] != '-' && credentialHeader(text[at:at+nameLen]) {
			lowerName := strings.ToLower(text[at : at+nameLen])
			if at > 0 && text[at-1] == '"' && isEscapedQuote(text, at-1) && at+nameLen+1 < n &&
				text[at+nameLen] == '\\' && text[at+nameLen+1] == '"' {
				if ns, ne, ok := escapedHeaderCut(text, at+nameLen+2, lowerName); ok {
					out = append(out, text[at:ns]...)
					out = append(out, Redacted...)
					at = ne
					continue
				}
			} else {
				isJSONQuotedKey := at > 0 && text[at-1] == '"' && !isEscapedQuote(text, at-1) &&
					at+nameLen < n && text[at+nameLen] == '"'
				if !isJSONQuotedKey {
					if ns, ne, ok := bareHeaderCut(text, at+nameLen, lowerName); ok {
						out = append(out, text[at:ns]...)
						out = append(out, Redacted...)
						at = ne
						continue
					}
				}
			}
		}
		step := nameLen
		if step < 1 {
			step = 1
		}
		for k := 1; k < step; k++ {
			if afterLiteralNewline(text, at+k) {
				step = k
				break
			}
		}
		out = append(out, text[at:at+step]...)
		at += step
	}
	return string(out)
}

func isPort(afterColon string) bool {
	digits := 0
	for digits < len(afterColon) && isASCIIDigit(afterColon[digits]) {
		digits++
	}
	return digits > 0 && digits < len(afterColon) && afterColon[digits] == '/'
}

// colonIsPort reports whether the colon at colon in token starts a numeric
// host port (digits followed by a path or delimiter), rather than a userinfo
// password separator.
func colonIsPort(token string, colon int) bool {
	i := colon + 1
	for i < len(token) && isASCIIDigit(token[i]) {
		i++
	}
	if i == colon+1 {
		return false
	}
	if i >= len(token) {
		return true
	}
	b := token[i]
	return b == '/' || b == '?' || b == '#' || strings.IndexByte(",;\"'()[]<>&|", b) >= 0
}

func urlSchemeBoundary(b byte) bool {
	return strings.IndexByte(",;\"'()[]<>&|@", b) >= 0
}

// schemeStartAfterDelimiter reports whether the separator at colon is
// preceded by a scheme name that itself follows a real URL delimiter.
func schemeStartAfterDelimiter(token string, colon int) bool {
	i := colon
	for i > 0 {
		b := token[i-1]
		if isASCIIAlnum(b) || b == '+' || b == '.' || b == '-' {
			i--
			continue
		}
		break
	}
	if i == colon || i == 0 || !isASCIIAlpha(token[i]) {
		return false
	}
	return urlSchemeBoundary(token[i-1])
}

// userinfoTokenSep returns the separator length for an inner URL boundary at
// i, or 0 when the bytes at i are ordinary userinfo content.
func userinfoTokenSep(token string, i int, openUserinfo bool) int {
	n := len(token)
	if token[i] == ':' {
		if i+2 < n && token[i+1] == '/' && token[i+2] == '/' {
			if !openUserinfo && schemeStartAfterDelimiter(token, i) {
				return 3
			}
			return 0
		}
		if i+4 < n && token[i+1] == '\\' && token[i+2] == '/' && token[i+3] == '\\' && token[i+4] == '/' {
			if !openUserinfo && schemeStartAfterDelimiter(token, i) {
				return 5
			}
			return 0
		}
		return 0
	}
	if token[i] == '/' && i+1 < n && token[i+1] == '/' {
		if openUserinfo {
			return 0
		}
		if i == 0 || !wordByte(token[i-1]) {
			return 2
		}
		return 0
	}
	if token[i] == '\\' && i+3 < n && token[i+1] == '/' && token[i+2] == '\\' && token[i+3] == '/' {
		if openUserinfo {
			return 0
		}
		if i == 0 || !wordByte(token[i-1]) {
			return 4
		}
		return 0
	}
	return 0
}

func redactUserinfoToken(out []byte, token string, atPos int) []byte {
	segStart := 0
	openUserinfo := false
	slashSinceSeg := false
	for i := 0; i < atPos; {
		if token[i] == '%' && i+2 < len(token) {
			if token[i+1] == '4' && token[i+2] == '0' {
				openUserinfo = false
				i += 3
				continue
			}
			if token[i+1] == '3' && (token[i+2] == 'a' || token[i+2] == 'A') {
				if !slashSinceSeg {
					openUserinfo = true
				}
				i += 3
				continue
			}
		}
		if token[i] == '@' {
			openUserinfo = false
			i++
			continue
		}
		if sep := userinfoTokenSep(token, i, openUserinfo); sep > 0 {
			out = redactUserinfoSegment(out, token[segStart:i])
			out = append(out, token[i:i+sep]...)
			i += sep
			segStart = i
			slashSinceSeg = false
			continue
		}
		switch token[i] {
		case ':':
			if !openUserinfo && !slashSinceSeg && !colonIsPort(token, i) {
				openUserinfo = true
			}
		case '/':
			slashSinceSeg = true
		}
		i++
	}
	return redactUserinfoSegment(out, token[segStart:])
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
		case strings.HasPrefix(text[at:], `:\/\/`):
			sepLen = 5
		case at+1 < n && text[at] == '/' && text[at+1] == '/' && (at == 0 || !wordByte(text[at-1])):
			sepLen = 2
		case at+3 < n && text[at] == '\\' && text[at+1] == '/' && text[at+2] == '\\' && text[at+3] == '/' &&
			(at == 0 || !wordByte(text[at-1])):
			sepLen = 4
		}
		if sepLen > 0 {
			start := at + sepLen
			end := start
			for end < n && !isASCIISpace(text[end]) && strings.IndexByte("?#\"'<>`", text[end]) < 0 {
				end++
			}
			token := text[start:end]
			atPos, _ := lastUserinfoAt(token)
			if atPos < 0 {
				out = append(out, text[at:end]...)
				at = end
				continue
			}
			out = append(out, text[at:start]...)
			out = redactUserinfoToken(out, token, atPos)
			at = end
			continue
		}
		out = append(out, text[at])
		at++
	}
	return string(out)
}
