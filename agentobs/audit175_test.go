package agentobs_test

import (
	"strings"
	"testing"
	"time"

	"github.com/thinkseek/spawn-node/agentobs"
)

// Audit 175 P1-1/P1-2/P2-9: pathological separator, JSON-container and CLI
// flag inputs are scanned in linear time rather than O(N^2).
func TestRedactStringAudit175LinearTime(t *testing.T) {
	cases := []struct {
		name  string
		input string
	}{
		{"repeated scheme-relative separators", strings.Repeat("//", 20000)},
		{"repeated scheme separators", strings.Repeat("://", 20000)},
		{"unbalanced repeated JSON containers", strings.Repeat(`"token":[`, 50000)},
		{"deeply nested unbalanced JSON container", `{"password":` + strings.Repeat("[", 20000) + `"hunter2"`},
		{"repeated mysql -p flags", "mysql " + strings.Repeat("-pa ", 50000)},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			start := time.Now()
			got := agentobs.RedactString(tc.input)
			elapsed := time.Since(start)
			if elapsed >= 200*time.Millisecond {
				t.Fatalf("RedactString took %v, want well under 200ms", elapsed)
			}
			if tc.name == "deeply nested unbalanced JSON container" && strings.Contains(got, "hunter2") {
				t.Fatalf("secret survived deep truncated container: %q", got)
			}
			if twice := agentobs.RedactString(got); twice != got {
				t.Fatalf("not idempotent")
			}
		})
	}
	if got := agentobs.RedactString("mysql " + strings.Repeat("-pa ", 3)); got != "mysql "+strings.Repeat("-p"+agentobs.Redacted+" ", 3) {
		t.Fatalf("mysql -p flags = %q", got)
	}
	if in := "notdb " + strings.Repeat("-pa ", 3); agentobs.RedactString(in) != in {
		t.Fatalf("non-mysql -p flags changed: %q", agentobs.RedactString(in))
	}
}

// Audit 175 P1-4: secrets inside an unbalanced/truncated JSON container are
// redacted conservatively instead of leaking the string values.
func TestRedactStringAudit175TruncatedJSONContainers(t *testing.T) {
	r := agentobs.Redacted
	cases := []struct {
		name, input, want string
		secrets           []string
	}{
		{
			name:    "truncated array",
			input:   `{"password":["hunter2"`,
			want:    `{"password":["` + r + `"`,
			secrets: []string{"hunter2"},
		},
		{
			name:    "truncated object",
			input:   `{"token":{"secret":"hunter2"`,
			want:    `{"token":{"secret":"` + r + `"`,
			secrets: []string{"hunter2"},
		},
		{
			name:    "truncated multiline",
			input:   "{\"password\":\n  [\"hunter2\"\n",
			want:    "{\"password\":\n  [\"" + r + "\"\n",
			secrets: []string{"hunter2"},
		},
	}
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

// Audit 175 P1-3: obs-fold across trailing whitespace, obs-fold on every
// credential header, and quoted credential values after an auth scheme.
func TestRedactStringAudit175HeaderFoldAndQuotedScheme(t *testing.T) {
	r := agentobs.Redacted
	cases := []struct {
		name, input, want string
		secrets           []string
	}{
		{
			name:    "authorization fold after trailing space",
			input:   "Authorization: Basic abc \r\n  d29yZA==\r\nX: y",
			want:    "Authorization: Basic " + r + "\r\nX: y",
			secrets: []string{"abc", "d29yZA=="},
		},
		{
			name:    "x-api-key obs-fold",
			input:   "X-Api-Key: abc\r\n def\r\nX: y",
			want:    "X-Api-Key: " + r + "\r\nX: y",
			secrets: []string{"abc", "def"},
		},
		{
			name:    "quoted value after scheme",
			input:   `Authorization: Basic "secretvalue"`,
			want:    `Authorization: Basic "` + r + `"`,
			secrets: []string{"secretvalue"},
		},
		{
			name:    "single-quoted value after scheme",
			input:   `Authorization: Basic 'secret value'`,
			want:    `Authorization: Basic '` + r + `'`,
			secrets: []string{"secret value", "value"},
		},
	}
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

// Audit 181 P1-1: multiple URLs in one whitespace-delimited token each have
// their own userinfo redacted instead of skipping the whole token.
func TestRedactStringAudit181UserinfoMultiURL(t *testing.T) {
	r := agentobs.Redacted
	cases := []struct {
		name, input, want string
		secrets           []string
	}{
		{
			name:    "comma-separated URLs",
			input:   "http://example.com/path,http://user:secret@evil.com",
			want:    "http://example.com/path,http://user:" + r + "@evil.com",
			secrets: []string{"secret"},
		},
		{
			name:    "port then comma-separated URL",
			input:   "http://example.com:8080/path,http://u:p@h",
			want:    "http://example.com:8080/path,http://u:" + r + "@h",
			secrets: []string{"u:p@h", "p@"},
		},
		{
			name:    "assignment semicolon-separated URL",
			input:   "foo=http://example.com/a;http://u:p@h",
			want:    "foo=http://example.com/a;http://u:" + r + "@h",
			secrets: []string{"u:p@h", "p@"},
		},
		{
			name:    "https comma-separated URL",
			input:   "x=https://a.b/c,https://u:p@h",
			want:    "x=https://a.b/c,https://u:" + r + "@h",
			secrets: []string{"u:p@h", "p@"},
		},
		{
			name:    "multiple credentialed URLs",
			input:   "http://u1:p1@h1,http://u2:p2@h2",
			want:    "http://u1:" + r + "@h1,http://u2:" + r + "@h2",
			secrets: []string{"p1", "p2"},
		},
		{
			name:    "scheme-relative second URL",
			input:   "http://example.com/a,//u:p@h",
			want:    "http://example.com/a,//u:" + r + "@h",
			secrets: []string{"u:p@h", "p@"},
		},
	}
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

// Audit 181 P1-1: the multi-URL userinfo scan stays linear in the token size,
// including many URLs with credentials and repeated separators before an '@'.
func TestRedactStringAudit181UserinfoLinearTime(t *testing.T) {
	r := agentobs.Redacted
	cases := []struct {
		name, input, want string
	}{
		{
			name:  "many URLs then credentials",
			input: strings.Repeat("http://a/b,", 10000) + "http://u:p@h",
			want:  strings.Repeat("http://a/b,", 10000) + "http://u:" + r + "@h",
		},
		{
			name:  "many separators then @",
			input: strings.Repeat("//", 20000) + "@x",
			want:  strings.Repeat("//", 20000) + "@x",
		},
		{
			name:  "many separators then credentials",
			input: strings.Repeat("//", 20000) + "u:p@x",
			want:  strings.Repeat("//", 20000) + "u:" + r + "@x",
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
				t.Fatalf("RedactString multi-URL mismatch:\n got: %.120q...\nwant: %.120q...", got, tc.want)
			}
			if twice := agentobs.RedactString(got); twice != got {
				t.Fatalf("not idempotent")
			}
		})
	}
}

// Audit 181 P2-2: escaped quotes inside quoted credential-header values do not
// end the value early, and quoted values continue across obs-fold lines.
func TestRedactStringAudit181QuotedHeaderEscapesAndFold(t *testing.T) {
	r := agentobs.Redacted
	cases := []struct {
		name, input, want string
		secrets           []string
	}{
		{
			name:    "authorization escaped double quote",
			input:   `Authorization: Basic "ab\"cd"`,
			want:    `Authorization: Basic "` + r + `"`,
			secrets: []string{"ab\\\"cd", `cd"`},
		},
		{
			name:    "x-api-key escaped double quote",
			input:   `X-Api-Key: "ab\"cd"`,
			want:    `X-Api-Key: "` + r + `"`,
			secrets: []string{"ab\\\"cd", `cd"`},
		},
		{
			name:    "authorization quoted obs-fold CRLF",
			input:   "Authorization: Basic \"abc\"\r\n def\r\nX: y",
			want:    "Authorization: Basic \"" + r + "\r\nX: y",
			secrets: []string{"abc", "def"},
		},
		{
			name:    "authorization quoted obs-fold LF tab",
			input:   "Authorization: Basic \"abc\"\n\tdef\nX: y",
			want:    "Authorization: Basic \"" + r + "\nX: y",
			secrets: []string{"abc", "def"},
		},
		{
			name:    "x-api-key quoted obs-fold CRLF",
			input:   "X-Api-Key: \"abc\"\r\n def\r\nX: y",
			want:    "X-Api-Key: \"" + r + "\r\nX: y",
			secrets: []string{"abc", "def"},
		},
	}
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
