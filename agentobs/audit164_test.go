package agentobs_test

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/thinkseek/spawn-node/agentobs"
)

// Audit 164 P1-1: residual RedactString credential leaks across header
// spacing, obs-fold continuations, JSON containers/newlines, and
// scheme-relative URL userinfo.
func TestRedactStringAudit164LeakShapes(t *testing.T) {
	r := agentobs.Redacted
	cases := []struct {
		name    string
		input   string
		want    string
		secrets []string
		json    bool
	}{
		{
			name:    "authorization zero OWS",
			input:   "Authorization:Basic dXNlcjpwYXNzd29yZA==",
			want:    "Authorization:Basic " + r,
			secrets: []string{"dXNlcjpwYXNzd29yZA"},
		},
		{
			name:    "proxy-authorization zero OWS",
			input:   "Proxy-Authorization:Basic cHJveHk6c2VjcmV0",
			want:    "Proxy-Authorization:Basic " + r,
			secrets: []string{"cHJveHk6c2VjcmV0"},
		},
		{
			name:    "cookie zero OWS",
			input:   "Cookie:sid=abc123secretvalue",
			want:    "Cookie:" + r,
			secrets: []string{"abc123secretvalue"},
		},
		{
			name:    "authorization multiple spaces after scheme",
			input:   "Authorization: Basic   dXNlcjpwYXNzd29yZA==",
			want:    "Authorization: Basic   " + r,
			secrets: []string{"dXNlcjpwYXNzd29yZA"},
		},
		{
			name:    "authorization tab after scheme",
			input:   "Authorization: Basic\tdXNlcjpwYXNzd29yZA==",
			want:    "Authorization: Basic\t" + r,
			secrets: []string{"dXNlcjpwYXNzd29yZA"},
		},
		{
			name:    "custom scheme multiple spaces",
			input:   "Authorization: Custom   opaqueSecretValue987",
			want:    "Authorization: Custom   " + r,
			secrets: []string{"opaqueSecretValue987"},
		},
		{
			name:    "authorization obs-fold LF",
			input:   "Authorization: Basic dXNlcjpwYXNz\n  d29yZA==\nX-Trace: keep",
			want:    "Authorization: Basic " + r + "\nX-Trace: keep",
			secrets: []string{"dXNlcjpwYXNz", "d29yZA=="},
		},
		{
			name:    "proxy-authorization obs-fold CRLF",
			input:   "Proxy-Authorization: Basic abc\r\n\tdef\r\nHost: keep",
			want:    "Proxy-Authorization: Basic " + r + "\r\nHost: keep",
			secrets: []string{"abc", "def"},
		},
		{
			name:    "cookie obs-fold",
			input:   "Cookie: sid=abc;\r\n  token=def\r\nX: y",
			want:    "Cookie: " + r + "\r\nX: y",
			secrets: []string{"sid=abc", "token=def"},
		},
		{
			name:    "set-cookie obs-fold",
			input:   "Set-Cookie: sid=abc\n\tPath=/; HttpOnly\nX: y",
			want:    "Set-Cookie: " + r + "\nX: y",
			secrets: []string{"sid=abc", "Path=/"},
		},
		{
			name:    "json whitespace and newline before value",
			input:   "{\n  \"api_key\"\n  :\n  \t\"secretValue123\"\n}",
			want:    "{\n  \"api_key\"\n  :\n  \t\"" + r + "\"\n}",
			secrets: []string{"secretValue123"},
			json:    true,
		},
		{
			name:    "json array authorization",
			input:   `{"authorization":["Basic dXNlcjpwYXNzd29yZA=="]}`,
			want:    `{"authorization":["` + r + `"]}`,
			secrets: []string{"dXNlcjpwYXNzd29yZA"},
			json:    true,
		},
		{
			name:    "json array set-cookie",
			input:   `{"set-cookie":["sid=abc123secret; Path=/","sid=def456secret; HttpOnly"]}`,
			want:    `{"set-cookie":["` + r + `","` + r + `"]}`,
			secrets: []string{"abc123secret", "def456secret"},
			json:    true,
		},
		{
			name:    "json nested authorization object",
			input:   `{"authorization":{"scheme":"Bearer","value":"opaqueSecretValue987"}}`,
			want:    `{"authorization":{"scheme":"` + r + `","value":"` + r + `"}}`,
			secrets: []string{"opaqueSecretValue987"},
			json:    true,
		},
		{
			name:    "scheme-relative URL userinfo",
			input:   `fetch("//alice:hunter2pass@cdn.example/x")`,
			want:    `fetch("//alice:` + r + `@cdn.example/x")`,
			secrets: []string{"hunter2pass"},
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
			if tc.json && !json.Valid([]byte(got)) {
				t.Fatalf("redacted JSON is invalid: %q", got)
			}
			if twice := agentobs.RedactString(got); twice != got {
				t.Fatalf("not idempotent:\nonce:  %q\ntwice: %q", got, twice)
			}
		})
	}
}
