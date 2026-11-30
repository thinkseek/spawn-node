// Package agentobs collects, fuses, redacts, and pushes local
// `agent.observed` events to `POST /node/v1/agent-events`.
package agentobs

import (
	"bytes"
	"encoding/json"
	"regexp"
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

var (
	pemBeginRE = regexp.MustCompile(`-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----`)
	pemEndRE   = regexp.MustCompile(`-----END [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----`)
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
	out := pemBlocks(s)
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

// pemBlocks redacts PEM private keys: a whole BEGIN...END block, the key rows
// next to a lone BEGIN or END marker, and long key rows anywhere.
func pemBlocks(text string) string {
	var out strings.Builder
	at := 0
	for at < len(text) {
		loc := pemBeginRE.FindStringIndex(text[at:])
		if loc == nil {
			out.WriteString(text[at:])
			break
		}
		beg := at + loc[0]
		hdrEnd := at + loc[1]
		out.WriteString(text[at:beg])

		if endLoc := pemEndRE.FindStringIndex(text[hdrEnd:]); endLoc != nil {
			out.WriteString(Redacted)
			at = hdrEnd + endLoc[1]
			continue
		}

		// Truncated PEM block without END marker: consume the BEGIN line and
		// the key rows after it; a short row is the key's last and ends the run.
		pos := hdrEnd
		if nl := strings.IndexByte(text[pos:], '\n'); nl >= 0 {
			pos += nl + 1
			for pos < len(text) {
				nextNL := strings.IndexByte(text[pos:], '\n')
				var line string
				if nextNL >= 0 {
					line = text[pos : pos+nextNL]
				} else {
					line = text[pos:]
				}
				n := len(pemToken(line))
				if n < pemLastRowMin {
					break
				}
				if nextNL >= 0 {
					pos += nextNL + 1
				} else {
					pos = len(text)
				}
				if n < pemRowMin {
					break
				}
			}
			// Keep trailing newline if we stopped at line end.
			if pos > hdrEnd && pos <= len(text) && text[pos-1] == '\n' {
				pos--
			}
		} else {
			pos = len(text)
		}
		out.WriteString(Redacted)
		at = pos
	}
	return longKeyRows(lonePEMEndBlocks(out.String()))
}

// lonePEMEndBlocks catches the tail of a PEM private key whose BEGIN header scrolled off
// or arrived in an earlier chunk, scrubbing the key rows immediately above END.
func lonePEMEndBlocks(text string) string {
	var out strings.Builder
	cur := text
	for {
		endLoc := pemEndRE.FindStringIndex(cur)
		if endLoc == nil {
			out.WriteString(cur)
			break
		}
		endStart, endStop := endLoc[0], endLoc[1]
		cutStart := endStart
		minLen := pemLastRowMin // the row touching END may be the key's short last row
		searchEnd := strings.LastIndexByte(cur[:endStart], '\n')
		for searchEnd > 0 {
			prevNL := strings.LastIndexByte(cur[:searchEnd], '\n')
			prevLineStart := 0
			if prevNL >= 0 {
				prevLineStart = prevNL + 1
			}
			if len(pemToken(cur[prevLineStart:searchEnd])) < minLen {
				break
			}
			minLen = pemRowMin
			cutStart = prevLineStart
			if prevNL < 0 {
				break
			}
			searchEnd = prevNL
		}
		out.WriteString(cur[:cutStart])
		out.WriteString(Redacted)
		cur = cur[endStop:]
	}
	return out.String()
}

// longKeyRows redacts, in any text, each row whose token has pemLongRowMin+
// characters and both upper- and lower-case letters: a key row whose markers
// came in other reads, or a long path spelled only in base64 characters. Hex
// digests are single-case, so they stay. It scans the text in place and copies
// only from the first change; a text without such a row comes back as is.
func longKeyRows(text string) string {
	var out strings.Builder
	done, at := 0, 0
	for row := range strings.SplitSeq(text, "\n") {
		if len(row) >= pemLongRowMin && strings.ContainsFunc(row, unicode.IsUpper) &&
			strings.ContainsFunc(row, unicode.IsLower) && len(pemToken(row)) >= pemLongRowMin {
			out.WriteString(text[done:at])
			out.WriteString(Redacted)
			done = at + len(row)
		}
		at += len(row) + 1
	}
	if done == 0 {
		return text
	}
	out.WriteString(text[done:])
	return out.String()
}

// A key row is redacted whole, gutter included. Next to a marker it needs
// pemRowMin characters, except the key's short last row (touching END, or
// ending a BEGIN run).
// Limit: a row must not wrap; agent terminals are 200 columns wide.
// Fails closed: any base64- or number-shaped row by a lone marker is taken,
// and so is a markerless 60+ mixed-case one (for example a SHA-512 manifest).
const (
	pemRowMin     = 8
	pemLastRowMin = 2 // padding included
	pemLongRowMin = 60
)

// gutter is one character a TUI draws around a row: a space, a box bar
// (│ ┃ ║ |) or the tool-result hook ⎿.
const gutter = `\s\pZ\x{2502}\x{2503}\x{2551}|\x{23BF}`

// pemRowRE matches a row that is one strict base64 token (group 1; = only as
// padding at the end, at most two) inside a TUI gutter: gutter characters and
// line numbers, a number followed by →, : or a gutter character. A terminal
// renders the tab of cat -n as one to eight spaces.
var pemRowRE = regexp.MustCompile(`^(?:[` + gutter + `]|[0-9]+[\x{2192}:` + gutter + `])*` +
	`([A-Za-z0-9+/]+={0,2})[` + gutter + `]*$`)

// pemToken returns the base64 token a row holds, or "" for any other row.
func pemToken(row string) string {
	if m := pemRowRE.FindStringSubmatch(row); m != nil {
		return m[1]
	}
	return ""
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
			spaced := start+1 < n && strings.IndexByte(" \t\"'", text[start+1]) >= 0
			if sep == '=' || (sep == ':' && spaced) {
				start++
				for start < n && strings.IndexByte(" \t\"'", text[start]) >= 0 {
					start++
				}
				lowerName := strings.ToLower(text[at : at+nameLen])
				if lowerName == "cookie" || lowerName == "set-cookie" {
					end := start
					for end < n && text[end] != '\n' && text[end] != '\r' && strings.IndexByte("\"'}", text[end]) < 0 {
						end++
					}
					for end > start && (text[end-1] == ' ' || text[end-1] == '\t') {
						end--
					}
					if end > start && text[start:end] != Redacted {
						out = append(out, text[at:start]...)
						out = append(out, Redacted...)
						at = end
						continue
					}
				} else {
					// Preserve auth scheme word (e.g. `Basic ` or `token `) only on Authorization headers.
					if sep == ':' && (lowerName == "authorization" || lowerName == "proxy-authorization") {
						word := 0
						for start+word < n && isASCIIAlpha(text[start+word]) {
							word++
						}
						if word > 0 && start+word+1 < n && text[start+word] == ' ' &&
							!isASCIISpace(text[start+word+1]) && strings.IndexByte("\"'", text[start+word+1]) < 0 {
							start += word + 1
						}
					}
					end := valueEnd(text, start, "\"',;}&")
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
		if strings.HasPrefix(text[at:], "://") {
			start := at + 3
			end := start
			for end < n && !isASCIISpace(text[end]) && strings.IndexByte("?#\"'<>`", text[end]) < 0 {
				end++
			}
			token := text[start:end]
			if lastAt := strings.LastIndexByte(token, '@'); lastAt > 0 {
				if colon := strings.IndexByte(token[:lastAt], ':'); colon >= 0 &&
					!strings.ContainsRune(token[:colon], '/') &&
					colon+1 < lastAt &&
					!isPort(token[colon+1:lastAt]) &&
					token[colon+1:lastAt] != Redacted {
					out = append(out, text[at:start+colon+1]...)
					out = append(out, Redacted...)
					out = append(out, '@')
					at = start + lastAt + 1
					continue
				}
			}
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
	for _, suffix := range []string{"TOKEN", "SECRET", "KEY", "AUTH", "CREDENTIALS", "COOKIE"} {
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
				for start < n && (text[start] == ' ' || text[start] == '\t') {
					start++
				}
				if start < n && text[start] == ':' {
					start++
					for start < n && (text[start] == ' ' || text[start] == '\t') {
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
	for at < n {
		if text[at] == '\n' {
			lineStart = at + 1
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
				case flagLen > 2 && strings.HasPrefix(flag, "-p") && !strings.HasPrefix(flag, "--") &&
					(strings.Contains(line, "mysql") || strings.Contains(line, "mariadb")):
					secStart, secEnd, hasSecret = at+2, at+flagLen, true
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
	return secretName(upper) ||
		strings.Contains(upper, "DATABASE_URL") ||
		upper == "AUTHORIZATION"
}

func scrubAny(v any, keyHint string) any {
	switch tv := v.(type) {
	case map[string]any:
		out := make(map[string]any, len(tv))
		for k, val := range tv {
			out[k] = scrubAny(val, k)
		}
		return out
	case []any:
		out := make([]any, len(tv))
		for i, item := range tv {
			out[i] = scrubAny(item, keyHint)
		}
		return out
	case string:
		if keyHint != "" && isSensitiveKey(keyHint) && tv != "" {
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
		return json.RawMessage(`{"truncated":true}`)
	}
	return json.RawMessage(out)
}
