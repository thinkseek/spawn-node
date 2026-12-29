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
