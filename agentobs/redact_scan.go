package agentobs

import "strings"

// redactUserinfoSegment copies one URL authority segment after a separator,
// replacing the password of a userinfo credential with Redacted.
func redactUserinfoSegment(out []byte, seg string) []byte {
	lastAt := strings.LastIndexByte(seg, '@')
	if lastAt > 0 {
		if colon := strings.IndexByte(seg[:lastAt], ':'); colon >= 0 &&
			!strings.ContainsRune(seg[:colon], '/') &&
			colon+1 < lastAt &&
			!isPort(seg[colon+1:lastAt]) &&
			seg[colon+1:lastAt] != Redacted {
			out = append(out, seg[:colon+1]...)
			out = append(out, Redacted...)
			out = append(out, '@')
			return append(out, seg[lastAt+1:]...)
		}
	}
	return append(out, seg...)
}

// valueEndEscaped is valueEnd that skips backslash-escaped bytes inside
// quoted values.
func valueEndEscaped(s string, start int, stops string) int {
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
