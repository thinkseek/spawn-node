// Package agentobs collects, fuses, redacts, and pushes local
// `agent.observed` events to `POST /node/v1/agent-events`.
package agentobs

import (
	"bytes"
	"encoding/json"
	"regexp"
	"strings"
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
	secretPatterns = []*regexp.Regexp{
		regexp.MustCompile(`gh[pousr]_[A-Za-z0-9_]{10,}`),
		regexp.MustCompile(`github_pat_[A-Za-z0-9_]{20,}`),
		regexp.MustCompile(`sk-(?:ant-[A-Za-z0-9_-]{10,}|[A-Za-z0-9_-]{16,})`),
		regexp.MustCompile(`AIza[0-9A-Za-z_-]{20,}`),
		regexp.MustCompile(`AKIA[0-9A-Z]{16}`),
		regexp.MustCompile(`(?i)postgres(?:ql)?://[^\s"'<>` + "`" + `]+`),
	}
	bearerPattern = regexp.MustCompile(`(?i)(Bearer\s+)[A-Za-z0-9._~+/=-]{8,}`)
	kvPattern     = regexp.MustCompile(`(?i)\b([A-Z0-9_]*(?:TOKEN|API_KEY|PASSWORD|SECRET|PGPASSWORD)[A-Z0-9_]*)\s*=\s*(?:"[^"]*"|'[^']*'|[^\s"'&;]+)`)
)

// RedactString scrubs common API keys, bearer headers, Postgres DSNs, and
// inline token/password assignments from s before it leaves the node.
func RedactString(s string) string {
	out := kvPattern.ReplaceAllString(s, "$1="+Redacted)
	out = bearerPattern.ReplaceAllString(out, "$1"+Redacted)
	for _, re := range secretPatterns {
		out = re.ReplaceAllString(out, Redacted)
	}
	return out
}

// TruncateUTF8 shortens s to at most maxBytes without splitting a multi-byte rune.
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

// RedactEvent applies defense-in-depth egress redaction to one AgentEventEntry,
// strips any managed_session_id (control plane authoritative), and bounds sizes.
func RedactEvent(e *proto.AgentEventEntry) {
	if e == nil {
		return
	}
	e.Kind.Detail.ManagedSessionID = nil
	if e.Kind.Detail.Summary != nil {
		clean := TruncateUTF8(RedactString(*e.Kind.Detail.Summary), MaxSummaryBytes)
		e.Kind.Detail.Summary = &clean
	}
	e.Kind.Detail.Metadata = redactMetadataJSON(e.Kind.Detail.Metadata)
}

func isSensitiveKey(k string) bool {
	upper := strings.ToUpper(k)
	return strings.Contains(upper, "TOKEN") ||
		strings.Contains(upper, "SECRET") ||
		strings.Contains(upper, "PASSWORD") ||
		strings.Contains(upper, "API_KEY") ||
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
