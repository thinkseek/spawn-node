package agentobs

import (
	"encoding/json"
	"fmt"
	"strconv"
	"strings"

	"github.com/thinkseek/spawn-node/proto"
)

// Model usage from a Claude Code session transcript (AR-5C §4.3). The
// engine's transcript is the only source of what a session cost: the PTY
// screen carries no token counts. One line yields one entry, read exactly
// as spawn-core's `ingest::claude_usage` reads it, so the node and a local
// session count the same tokens.

// UsageFidelity and UsageOrigin tag a model_usage entry: read from the
// engine's native session, not the screen.
const (
	UsageFidelity = "session_enriched"
	UsageOrigin   = "native_session"
)

// UsageLine is one transcript line's usage.
type UsageLine struct {
	proto.ModelUsage
	AtMs int64
}

// ClaudeUsage reads one Claude Code transcript line as `ingest::claude_usage`
// does: only `type == "assistant"` with a non-empty `message.id`, a
// `message.usage` and a `timestamp` (RFC 3339, UTCMs); missing counts are 0,
// all four 0 is no usage; the model defaults to "unknown".
func ClaudeUsage(line string) (UsageLine, bool) {
	if !strings.Contains(line, `"usage"`) {
		return UsageLine{}, false
	}
	var v struct {
		Type      *string         `json:"type"`
		Timestamp *string         `json:"timestamp"`
		Message   json.RawMessage `json:"message"`
	}
	if json.Unmarshal([]byte(line), &v) != nil || v.Type == nil || *v.Type != "assistant" {
		return UsageLine{}, false
	}
	var m struct {
		ID    *string                    `json:"id"`
		Model json.RawMessage            `json:"model"` // any JSON: only a string names the model
		Usage map[string]json.RawMessage `json:"usage"`
	}
	if len(v.Message) == 0 || json.Unmarshal(v.Message, &m) != nil || m.ID == nil || *m.ID == "" || m.Usage == nil {
		return UsageLine{}, false
	}
	if v.Timestamp == nil {
		return UsageLine{}, false
	}
	at, ok := UTCMs(*v.Timestamp)
	if !ok {
		return UsageLine{}, false
	}
	count := func(name string) uint64 {
		n, err := strconv.ParseUint(string(m.Usage[name]), 10, 64) // as_u64: a non-negative integer, else 0
		if err != nil {
			return 0
		}
		return n
	}
	u := proto.ModelUsage{
		MessageID:        *m.ID,
		Model:            "unknown",
		InputTokens:      count("input_tokens"),
		OutputTokens:     count("output_tokens"),
		CacheWriteTokens: count("cache_creation_input_tokens"),
		CacheReadTokens:  count("cache_read_input_tokens"),
	}
	if u.InputTokens == 0 && u.OutputTokens == 0 && u.CacheWriteTokens == 0 && u.CacheReadTokens == 0 {
		return UsageLine{}, false
	}
	var model string
	if json.Unmarshal(m.Model, &model) == nil && model != "" {
		u.Model = model
	}
	return UsageLine{ModelUsage: u, AtMs: at}, true
}

// UsageKey is the entry's source_event_id:
// n:<boot8>:<terminal>:usage:<message_id>:<hex12(counts)>. It names no
// sequence, so a re-send (a re-tail, a restart) deduplicates, and one
// message whose count grows across its content blocks yields one entry
// per distinct count, as `claude_usage` keys it.
func UsageKey(bootID, terminal string, u proto.ModelUsage) string {
	boot8 := bootID
	if len(boot8) > 8 {
		boot8 = boot8[:8]
	}
	if boot8 == "" {
		boot8 = "00000000"
	}
	counts := fmt.Sprintf("%d:%d:%d:%d", u.InputTokens, u.OutputTokens, u.CacheWriteTokens, u.CacheReadTokens)
	return "n:" + boot8 + ":" + terminal + ":usage:" + u.MessageID + ":" + proto.SHA256Hex([]byte(counts))[:12]
}

// MaxUsageKeyBytes is the longest key the ledger takes (PR-2 refuses keys
// over 250 bytes).
const MaxUsageKeyBytes = 250

// BuildUsageEvent wraps one usage line as a redacted `agent.observed`
// entry of event kind model_usage, its metadata exactly the six members
// spawn-core's `Usage` (deny_unknown_fields) reads.
func BuildUsageEvent(bootID, terminal, engine, nativeSession string, u UsageLine) (proto.AgentEventEntry, error) {
	key := UsageKey(bootID, terminal, u.ModelUsage)
	if len(key) > MaxUsageKeyBytes || !proto.ValidEventKey(key) {
		return proto.AgentEventEntry{}, fmt.Errorf("agentobs: usage key over %d bytes or invalid", MaxUsageKeyBytes)
	}
	meta, err := json.Marshal(u.ModelUsage)
	if err != nil {
		return proto.AgentEventEntry{}, err
	}
	if !proto.ValidNodeLocalTerminal(terminal) {
		return proto.AgentEventEntry{}, fmt.Errorf("agentobs: invalid node-local terminal %q", terminal)
	}
	var enginePtr, nativePtr *string
	if engine != "" {
		enginePtr = &engine
	}
	if nativeSession != "" {
		nativePtr = &nativeSession
	}
	at := u.AtMs
	return proto.AgentEventEntry{
		SourceEventID: key,
		Kind: proto.AgentObservedKind{
			Name: proto.AgentEventObservedKind,
			Detail: proto.AgentObservedDetail{
				TerminalAddress: terminal,
				Engine:          enginePtr,
				NativeSessionID: nativePtr,
				Fidelity:        UsageFidelity,
				Origins:         []string{UsageOrigin},
				EventKind:       proto.ModelUsageEventKind,
				ObservedAtMs:    &at,
				Metadata:        meta,
			},
		},
	}, nil // never redacted: ids and counts only, and redaction must not alter them
}

// UTCMs is milliseconds since the epoch of an RFC 3339 time such as
// 2026-11-04T05:46:12.345Z or one with a numeric offset (+08:00), as
// spawn-core's `ingest::utc_ms` reads it: years 1 to 9999, fields in
// range, the fraction's first three digits; anything else is no time.
func UTCMs(text string) (int64, bool) {
	var offsetMs int64
	if t, ok := strings.CutSuffix(text, "Z"); ok {
		text = t
	} else {
		t, off, ok := numericZone(text)
		if !ok {
			return 0, false
		}
		text, offsetMs = t, off
	}
	date, clock, ok := strings.Cut(text, "T")
	if !ok {
		return 0, false
	}
	d := strings.SplitN(date, "-", 3)
	if len(d) != 3 {
		return 0, false
	}
	year, ok1 := parseI64(d[0])
	month, ok2 := parseI64(d[1])
	day, ok3 := parseI64(d[2])
	if !ok1 || !ok2 || !ok3 {
		return 0, false
	}
	hms, fraction, found := strings.Cut(clock, ".")
	if !found {
		fraction = "0"
	}
	c := strings.SplitN(hms, ":", 3)
	if len(c) != 3 {
		return 0, false
	}
	hour, ok1 := parseI64(c[0])
	minute, ok2 := parseI64(c[1])
	second, ok3 := parseI64(c[2])
	if !ok1 || !ok2 || !ok3 {
		return 0, false
	}
	for len(fraction) < 3 {
		fraction += "0"
	}
	millis, ok := parseI64(fraction[:3])
	if !ok {
		return 0, false
	}
	if year < 1 || year > 9999 || month < 1 || month > 12 || day < 1 || day > 31 ||
		hour < 0 || hour > 23 || minute < 0 || minute > 59 || second < 0 || second > 60 {
		return 0, false
	}
	shifted := year
	if month <= 2 {
		shifted--
	}
	era := floorDiv(shifted, 400)
	yearOfEra := shifted - era*400
	dayOfYear := (153*((month+9)%12)+2)/5 + day - 1
	dayOfEra := yearOfEra*365 + yearOfEra/4 - yearOfEra/100 + dayOfYear
	days := era*146097 + dayOfEra - 719468
	return (((days*24+hour)*60+minute)*60+second)*1000 + millis - offsetMs, true
}

// numericZone splits a trailing ±HH:MM off text.
func numericZone(text string) (string, int64, bool) {
	if len(text) < 6 {
		return "", 0, false
	}
	t, zone := text[:len(text)-6], text[len(text)-6:]
	var sign int64
	switch zone[0] {
	case '+':
		sign = 1
	case '-':
		sign = -1
	default:
		return "", 0, false
	}
	hs, ms, ok := strings.Cut(zone[1:], ":")
	if !ok {
		return "", 0, false
	}
	h, ok1 := parseI64(hs)
	m, ok2 := parseI64(ms)
	if !ok1 || !ok2 || h < 0 || h > 23 || m < 0 || m > 59 {
		return "", 0, false
	}
	return t, sign * (h*60 + m) * 60000, true
}

// parseI64 is Rust's str::parse::<i64>: an optional sign, then digits.
func parseI64(s string) (int64, bool) {
	v, err := strconv.ParseInt(s, 10, 64)
	return v, err == nil
}

func floorDiv(a, b int64) int64 {
	q := a / b
	if (a%b != 0) && ((a < 0) != (b < 0)) {
		q--
	}
	return q
}
