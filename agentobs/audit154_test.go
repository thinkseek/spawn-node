package agentobs_test

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/thinkseek/spawn-node/agentobs"
)

// Audit 154 P1-1: JSON-quoted authorization and proxy-authorization keys must
// be scrubbed at egress regardless of value scheme (Basic or custom).
func TestRedactAuthorizationJSONKeysAudit154(t *testing.T) {
	cases := []struct {
		name, input, secret string
	}{
		{
			name:   "lowercase authorization Basic",
			input:  `{"authorization":"Basic dXNlcjpwYXNzd29yZA=="}`,
			secret: "dXNlcjpwYXNzd29yZA",
		},
		{
			name:   "capitalized Authorization custom scheme",
			input:  `{"Authorization":"CustomScheme opaqueSecretValue987"}`,
			secret: "opaqueSecretValue987",
		},
		{
			name:   "lowercase proxy-authorization Basic",
			input:  `{"proxy-authorization":"Basic cHJveHk6c2VjcmV0"}`,
			secret: "cHJveHk6c2VjcmV0",
		},
		{
			name:   "nested capitalized Proxy-Authorization",
			input:  `{"headers":{"Proxy-Authorization":"Bearer abcdefghijkl12345"}}`,
			secret: "abcdefghijkl12345",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := agentobs.RedactString(tc.input)
			if strings.Contains(got, tc.secret) || !strings.Contains(got, agentobs.Redacted) {
				t.Fatalf("RedactString(%s) = %s, want redacted without %q", tc.input, got, tc.secret)
			}
		})
	}
}

// Audit 154 P1-1: metadata maps keyed by authorization/proxy-authorization must
// be scrubbed even when values are nested JSON structures.
func TestRedactAuthorizationMetadataKeysAudit154(t *testing.T) {
	raw := json.RawMessage(`{
		"authorization": "Basic dXNlcjpwYXNzd29yZA==",
		"Authorization": {"scheme": "Custom", "value": "opaqueSecretValue987"},
		"proxy-authorization": "Basic cHJveHk6c2VjcmV0",
		"Proxy-Authorization": ["Bearer abcdefghijkl12345"],
		"safe": "visible"
	}`)
	got := string(agentobs.RedactJSON(raw))
	for _, secret := range []string{
		"dXNlcjpwYXNzd29yZA", "opaqueSecretValue987", "cHJveHk6c2VjcmV0", "abcdefghijkl12345",
	} {
		if strings.Contains(got, secret) {
			t.Fatalf("RedactJSON leaked %q: %s", secret, got)
		}
	}
	if !strings.Contains(got, "visible") {
		t.Fatalf("RedactJSON dropped non-secret value: %s", got)
	}
}
