package agentobs_test

import (
	"strings"
	"testing"
	"time"

	"github.com/thinkseek/spawn-node/agentobs"
)

func checkAudit188Cases(t *testing.T, cases []struct {
	name, input, want string
	secrets           []string
}) {
	t.Helper()
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := agentobs.RedactString(tc.input)
			if got != tc.want {
				t.Fatalf("RedactString(%q)\n got: %q\nwant: %q", tc.input, got, tc.want)
			}
			for _, secret := range tc.secrets {
				if strings.Contains(got, secret) {
					t.Fatalf("secret %q survived: %q", secret, got)
				}
			}
			if twice := agentobs.RedactString(got); twice != got {
				t.Fatalf("not idempotent:\nonce:  %q\ntwice: %q", got, twice)
			}
		})
	}
}

// Audit 188 P1-1: cookie quoted values (with escapes) and obs-folded
// continuations are fully redacted without eating JSON closing braces.
func TestRedactStringAudit188CookieQuotedAndFold(t *testing.T) {
	r := agentobs.Redacted
	checkAudit188Cases(t, []struct {
		name, input, want string
		secrets           []string
	}{
		{"cookie quoted value", `Cookie: session="abc123secret"`, "Cookie: " + r, []string{"abc123secret"}},
		{"set-cookie quoted value", `Set-Cookie: sid="abc123secret"; Path=/`, "Set-Cookie: " + r, []string{"abc123secret", "Path=/"}},
		{"cookie quoted fold CRLF", "Cookie: \"a=b\"\r\n c=d", "Cookie: " + r, []string{"a=b", "c=d"}},
		{"cookie quoted with trailing semicolon fold", "Cookie: a=\"b\";\r\n c=d", "Cookie: " + r, []string{"a=\"b\"", "c=d"}},
		{"cookie escaped quote inside", `Cookie: session="abc\"def"`, "Cookie: " + r, []string{"abc\\\"def", "def"}},
		{"cookie fold after quoted continuation", "Cookie: a=\"b\"\r\n\tc=d\r\nX: y", "Cookie: " + r + "\r\nX: y", []string{"a=\"b\"", "c=d"}},
		{"cookie embedded in JSON preserves brace", `{"msg":"Cookie: session=abc123secret"}`, `{"msg":"Cookie: ` + r + `"}`, []string{"abc123secret"}},
		{"cookie embedded in JSON keeps closing brace", "Cookie: sid=abc123secret} more", "Cookie: " + r + "} more", []string{"abc123secret"}},
		{"JSON cookie key keeps valid JSON", `{"Cookie": "a=b", "x": 1}`, `{"Cookie": "` + r + `", "x": 1}`, []string{"a=b"}},
	})
}

// Audit 188 P1-2: unquoted header values do not honor backslash escapes, so
// escaped separators or backslash-newline never swallow the next header.
func TestRedactStringAudit188UnquotedHeaderNoEscape(t *testing.T) {
	r := agentobs.Redacted
	checkAudit188Cases(t, []struct {
		name, input, want string
		secrets           []string
	}{
		{"escaped comma", `X-Api-Key: abc\,Cookie: sid=secret`, "X-Api-Key: " + r + ",Cookie: " + r, []string{"abc", "sid=secret", "secret"}},
		{"escaped semicolon", `X-Api-Key: abc\;Cookie: sid=secret`, "X-Api-Key: " + r + ";Cookie: " + r, []string{"sid=secret", "secret"}},
		{"escaped brace", `X-Api-Key: abc\}Cookie: sid=secret`, "X-Api-Key: " + r + "}Cookie: " + r, []string{"sid=secret", "secret"}},
		{"backslash newline", "X-Api-Key: abc\\\\\nCookie: sid=secret", "X-Api-Key: " + r + "\nCookie: " + r, []string{"sid=secret", "secret"}},
		{"single backslash newline", "X-Api-Key: abc\\\nCookie: sid=secret", "X-Api-Key: " + r + "\nCookie: " + r, []string{"sid=secret", "secret"}},
	})
}

// Audit 188 P1-3: userinfo splitting ignores slash runs and embedded ://
// inside a user:pass segment with an upcoming @.
func TestRedactStringAudit188UserinfoSlashes(t *testing.T) {
	r := agentobs.Redacted
	checkAudit188Cases(t, []struct {
		name, input, want string
		secrets           []string
	}{
		{"triple slash password", "http://user:pass///more@host", "http://user:" + r + "@host", []string{"pass///more", "pass", "more"}},
		{"quad slash password", "http://user:pass////more@host", "http://user:" + r + "@host", []string{"pass////more", "more"}},
		{"scheme-like in password", "http://user://abc@host", "http://user:" + r + "@host", []string{"//abc", "abc"}},
		{"bang before slashes", "http://user:a!//b@host", "http://user:" + r + "@host", []string{"a!//b", "//b"}},
		{"plus before slashes", "http://user:a+//b@host", "http://user:" + r + "@host", []string{"a+//b", "//b"}},
		{"equals before slashes", "http://user:ab=//cd@host", "http://user:" + r + "@host", []string{"ab=//cd", "//cd"}},
		{"slash run with second URL", "http://user:pass///more@host,http://u2:p2@h2", "http://user:" + r + "@host,http://u2:" + r + "@h2", []string{"pass///more", "p2@"}},
		{"port then comma URL", "http://example.com:8080,http://u:p@h", "http://example.com:8080,http://u:" + r + "@h", []string{"u:p@h"}},
		{"path colon then comma URL", "http://example.com/a:b,http://u:p@h", "http://example.com/a:b,http://u:" + r + "@h", []string{"u:p@h"}},
		{"path then comma URL", "http://example.com/path,http://user:secret@evil.com", "http://example.com/path,http://user:" + r + "@evil.com", []string{"secret"}},
	})
}

// Audit 188 P1-4: numeric-only passwords are no longer exempted as ports.
func TestRedactStringAudit188NumericPasswordNotPort(t *testing.T) {
	r := agentobs.Redacted
	checkAudit188Cases(t, []struct {
		name, input, want string
		secrets           []string
	}{
		{"port-like path at stays", "https://example.com:8080/a@b/c", "https://example.com:8080/a@b/c", nil},
		{"numeric postgres password", "postgres://user:1234@host/db", "postgres://user:" + r + "@host/db", []string{"1234"}},
		{"numeric github password", "https://alice:123456@github.com/x", "https://alice:" + r + "@github.com/x", []string{"123456"}},
		{"numeric port password", "http://user:8080@host/x", "http://user:" + r + "@host/x", []string{"8080"}},
	})
}

// Audit 188 P2-1: escaped-quote JSON headers and literal \n header separators.
func TestRedactStringAudit188EscapedJSONHeadersAndLiteralNewline(t *testing.T) {
	r := agentobs.Redacted
	checkAudit188Cases(t, []struct {
		name, input, want string
		secrets           []string
	}{
		{"escaped JSON x-api-key", `\"X-Api-Key\":\"secret\"`, `\"X-Api-Key\":\"` + r + `\"`, []string{"secret"}},
		{"escaped JSON authorization", `\"Authorization\":\"Basic dXNlcjpwYXNz\"`, `\"Authorization\":\"Basic ` + r + `\"`, []string{"dXNlcjpwYXNz"}},
		{"escaped JSON cookie", `\"Cookie\":\"sid=abc123secret\"`, `\"Cookie\":\"` + r + `\"`, []string{"sid=abc123secret"}},
		{"escaped JSON cookie in object", `{\"Cookie\":\"sid=abc123secret\",\"x\":1}`, `{\"Cookie\":\"` + r + `\",\"x\":1}`, []string{"abc123secret"}},
		{"literal newline headers", `{"msg":"X-Api-Key: abc\nCookie: sid=secret"}`, `{"msg":"X-Api-Key: ` + r + `\nCookie: ` + r + `"}`, []string{"abc", "sid=secret"}},
		{"literal CRLF headers", `{"msg":"X-Api-Key: abc\r\nCookie: sid=secret"}`, `{"msg":"X-Api-Key: ` + r + `\r\nCookie: ` + r + `"}`, []string{"sid=secret"}},
	})
}

// Audit 188 P2-2: escaped-slash and percent-encoded URL userinfo.
func TestRedactStringAudit188EscapedAndEncodedUserinfo(t *testing.T) {
	r := agentobs.Redacted
	checkAudit188Cases(t, []struct {
		name, input, want string
		secrets           []string
	}{
		{"escaped slash scheme", `http:\/\/user:secret@host`, `http:\/\/user:` + r + `@host`, []string{"secret"}},
		{"escaped scheme-relative", `\/\/user:secret@host`, `\/\/user:` + r + `@host`, []string{"secret"}},
		{"percent-encoded userinfo", `http://user%3Asecret%40host`, `http://user%3A` + r + `%40host`, []string{"secret"}},
		{"percent-encoded lowercase colon", `http://user%3asecret%40host`, `http://user%3a` + r + `%40host`, []string{"secret"}},
		{"percent-encoded password in path URL stays", `http://example.com/a%3Ab%40c`, `http://example.com/a%3Ab%40c`, nil},
		{"escaped slash multi URL", `http:\/\/a\/b,http:\/\/u:p@h`, `http:\/\/a\/b,http:\/\/u:` + r + `@h`, []string{"u:p@h"}},
	})
}

// Audit 188 P2-3: empty-value obs-folds and quoted trailing punctuation folds.
func TestRedactStringAudit188EmptyAndTrailingPunctObsFold(t *testing.T) {
	r := agentobs.Redacted
	checkAudit188Cases(t, []struct {
		name, input, want string
		secrets           []string
	}{
		{"authorization empty fold", "Authorization:\r\n Basic dXNlcjpwYXNz", "Authorization:" + r, []string{"Basic dXNlcjpwYXNz", "dXNlcjpwYXNz"}},
		{"x-api-key spaces fold", "X-Api-Key:   \r\n secretvalue", "X-Api-Key:   " + r, []string{"secretvalue"}},
		{"empty LF tab fold", "Authorization:\n\tsecretvalue", "Authorization:" + r, []string{"secretvalue"}},
		{"quoted semicolon fold", "X-Api-Key: \"abc\";\r\n def\r\nX: y", "X-Api-Key: \"" + r + "\r\nX: y", []string{"abc", "def"}},
		{"scheme quoted comma fold", "Authorization: Basic \"abc\",\r\n def\r\nX: y", "Authorization: Basic \"" + r + "\r\nX: y", []string{"abc", "def"}},
	})
}

// Audit 188 P2-4: flags and assignments use escape-aware quoted scanning.
func TestRedactStringAudit188QuotedFlagAssignmentEscapes(t *testing.T) {
	r := agentobs.Redacted
	checkAudit188Cases(t, []struct {
		name, input, want string
		secrets           []string
	}{
		{"flag quoted escaped quote", `--token="abc\"def"`, `--token="` + r + `"`, []string{"abc", "def"}},
		{"flag unquoted escaped quote", `--token abc\"def`, `--token ` + r, []string{"abc", "def"}},
		{"assignment single escaped quote", `DB_PASS='abc\'def'`, `DB_PASS='` + r + `'`, []string{"abc", "def"}},
		{"flag single quote escaped double quote", `--password 'pa\"ss'`, `--password '` + r + `'`, []string{`pa\"ss`, `\"ss`}},
		{"assignment double escaped quote", `DB_PASS="abc\"def"`, `DB_PASS="` + r + `"`, []string{"abc", "def"}},
		{"assignment backslash parity", `DB_PASS='abc\\'`, `DB_PASS='` + r + `'`, []string{"abc"}},
	})
}

// Audit 188 P1-3/P1-4/P2-2 scaling: pathological URLs remain linear and
// idempotent.
func TestRedactStringAudit188LinearTimeAndIdempotency(t *testing.T) {
	r := agentobs.Redacted
	cases := []struct {
		name      string
		input     string
		want      string
		wantCount int
	}{
		{
			name:      "repeated credentialed URLs",
			input:     strings.Repeat("http://u:p@", 5000),
			want:      strings.Repeat("http://u:"+r+"@", 5000),
			wantCount: 5000,
		},
		{
			name:  "many URL paths then @x",
			input: strings.Repeat("http://a/b,", 10000) + "@x",
			want:  strings.Repeat("http://a/b,", 10000) + "@x",
		},
		{
			name:  "many slash separators then @x",
			input: strings.Repeat("//", 20000) + "@x",
			want:  strings.Repeat("//", 20000) + "@x",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			start := time.Now()
			got := agentobs.RedactString(tc.input)
			elapsed := time.Since(start)
			if elapsed >= 200*time.Millisecond {
				t.Fatalf("RedactString took %v, want well under 200ms", elapsed)
			}
			if got != tc.want {
				t.Fatalf("mismatch:\n got: %.120q...\nwant: %.120q...", got, tc.want)
			}
			if tc.wantCount > 0 && strings.Count(got, r) != tc.wantCount {
				t.Fatalf("redaction count=%d, want %d", strings.Count(got, r), tc.wantCount)
			}
			if twice := agentobs.RedactString(got); twice != got {
				t.Fatalf("not idempotent")
			}
		})
	}
}
