package agentexec

import (
	"encoding/json"
	"strings"

	"github.com/thinkseek/spawn-node/agentobs"
)

const t3SnapshotJSONMaxBytes = 112 * 1024

func t3Scrub(s string, maxBytes int) string {
	return agentobs.TruncateUTF8(agentobs.RedactString(strings.TrimSpace(s)), maxBytes)
}

func t3ScrubMarkdown(s string, maxBytes int) string {
	return TruncateMarkdownFenceSafe(agentobs.RedactString(strings.TrimSpace(s)), maxBytes)
}

func parseFenceLine(line string) (ch byte, n int, canClose bool) {
	line = strings.TrimSuffix(line, "\r")
	spaces := 0
	for spaces < len(line) && line[spaces] == ' ' && spaces < 3 {
		spaces++
	}
	rest := line[spaces:]
	if len(rest) < 3 || (rest[0] != '`' && rest[0] != '~') {
		return 0, 0, false
	}
	ch = rest[0]
	for n < len(rest) && rest[n] == ch {
		n++
	}
	if n < 3 {
		return 0, 0, false
	}
	after := rest[n:]
	if ch == '`' && strings.IndexByte(after, '`') >= 0 {
		return 0, 0, false
	}
	canClose = strings.Trim(after, " \t") == ""
	return ch, n, canClose
}

// TruncateMarkdownFenceSafe trims Markdown or diff text to at most maxBytes on
// a UTF-8 rune and newline boundary while tracking open ``` / ~~~ code fences.
// Any fence still open at the cut point is closed with "\n…(truncated)\n<fence>"
// so truncated Markdown never breaks code blocks in downstream renderers.
func TruncateMarkdownFenceSafe(s string, maxBytes int) string {
	if maxBytes <= 0 {
		return ""
	}
	if len(s) <= maxBytes {
		return s
	}
	const plainSuffix = "\n…(truncated)"
	closingFor := func(ch byte, n int) string {
		if ch == 0 {
			return plainSuffix
		}
		if n > 16 {
			n = 16
		}
		return "\n…(truncated)\n" + strings.Repeat(string(ch), n)
	}

	var (
		openChar     byte
		openLen      int
		bestEnd      int
		bestHasLine  bool
		bestOpenChar byte
		bestOpenLen  int
		nextLineOff  int
		pos          int
	)
	for pos < len(s) {
		nl := strings.IndexByte(s[pos:], '\n')
		var line string
		var lineEnd, nextPos int
		if nl >= 0 {
			line = s[pos : pos+nl]
			lineEnd = pos + nl
			nextPos = lineEnd + 1
		} else {
			line = s[pos:]
			lineEnd = len(s)
			nextPos = len(s)
		}

		nextOpenChar, nextOpenLen := openChar, openLen
		if fch, fn, canClose := parseFenceLine(line); fch != 0 {
			if openChar == 0 {
				nextOpenChar, nextOpenLen = fch, fn
			} else if fch == openChar && fn >= openLen && canClose {
				nextOpenChar, nextOpenLen = 0, 0
			}
		}

		suf := closingFor(nextOpenChar, nextOpenLen)
		if lineEnd+len(suf) <= maxBytes {
			bestEnd = lineEnd
			bestHasLine = true
			bestOpenChar = nextOpenChar
			bestOpenLen = nextOpenLen
			nextLineOff = nextPos
			openChar, openLen = nextOpenChar, nextOpenLen
			pos = nextPos
			continue
		}
		break
	}

	if !bestHasLine {
		const inlineSuffix = "…(truncated)"
		firstLine := s
		if nl := strings.IndexByte(s, '\n'); nl >= 0 {
			firstLine = s[:nl]
		}
		if fch, _, _ := parseFenceLine(firstLine); fch != 0 {
			if len(inlineSuffix) <= maxBytes {
				return inlineSuffix
			}
			return agentobs.TruncateUTF8(inlineSuffix, maxBytes)
		}
		if maxBytes > len(inlineSuffix)+4 {
			return agentobs.TruncateUTF8(s, maxBytes-len(inlineSuffix)) + inlineSuffix
		}
		return agentobs.TruncateUTF8(s, maxBytes)
	}

	suf := closingFor(bestOpenChar, bestOpenLen)
	usable := maxBytes - len(suf)
	if nextLineOff < len(s) && bestEnd < usable/2 {
		rest := s[nextLineOff:]
		nextLine := rest
		if nl := strings.IndexByte(rest, '\n'); nl >= 0 {
			nextLine = rest[:nl]
		}
		if fch, _, _ := parseFenceLine(nextLine); fch == 0 {
			avail := maxBytes - nextLineOff - len(suf)
			if avail > 0 {
				partial := agentobs.TruncateUTF8(nextLine, avail)
				if len(partial) > 0 {
					return s[:nextLineOff] + partial + suf
				}
			}
		}
	}

	return s[:bestEnd] + suf
}

func scrubPendingRequests(in []t3PendingRequest) []t3PendingRequest {
	if len(in) == 0 {
		return nil
	}
	out := make([]t3PendingRequest, 0, min(len(in), 16))
	for _, pr := range in {
		if len(out) >= 16 {
			break
		}
		var opts []t3ApprovalOption
		if len(pr.Options) > 0 {
			opts = make([]t3ApprovalOption, 0, min(len(pr.Options), 16))
			for _, o := range pr.Options {
				if len(opts) >= 16 {
					break
				}
				opts = append(opts, t3ApprovalOption{
					Decision: o.Decision,
					Label:    t3Scrub(o.Label, 256),
					Warning:  t3Scrub(o.Warning, 512),
				})
			}
		}
		var qs []t3UserInputQuestion
		if len(pr.Questions) > 0 {
			qs = make([]t3UserInputQuestion, 0, min(len(pr.Questions), 16))
			for _, q := range pr.Questions {
				if len(qs) >= 16 {
					break
				}
				var qopts []t3UserInputOption
				if len(q.Options) > 0 {
					qopts = make([]t3UserInputOption, 0, min(len(q.Options), 16))
					for _, o := range q.Options {
						if len(qopts) >= 16 {
							break
						}
						qopts = append(qopts, t3UserInputOption{
							Label:       t3Scrub(o.Label, 256),
							Description: t3Scrub(o.Description, 512),
							Value:       t3Scrub(o.Value, 256),
						})
					}
				}
				qs = append(qs, t3UserInputQuestion{
					ID:                q.ID,
					Header:            t3Scrub(q.Header, 128),
					Question:          t3Scrub(q.Question, 1024),
					Options:           qopts,
					MultiSelect:       q.MultiSelect,
					AllowCustomAnswer: q.AllowCustomAnswer,
				})
			}
		}
		out = append(out, t3PendingRequest{
			ID:        pr.ID,
			Kind:      pr.Kind,
			Prompt:    t3Scrub(pr.Prompt, 2048),
			Reason:    t3Scrub(pr.Reason, 1024),
			Options:   opts,
			Questions: qs,
		})
	}
	return out
}

func buildT3SnapshotJSON(resp t3ThreadShowResponse) *string {
	return buildT3SnapshotJSONWithLimit(resp, t3SnapshotJSONMaxBytes)
}

func buildT3SnapshotJSONWithLimit(resp t3ThreadShowResponse, limit int) *string {
	if limit <= 0 {
		return nil
	}
	type wireMsg struct {
		ID        string `json:"id,omitempty"`
		Role      string `json:"role"`
		Text      string `json:"text"`
		Streaming bool   `json:"streaming,omitempty"`
		UpdatedAt string `json:"updated_at,omitempty"`
	}
	type wirePayload struct {
		Title           string             `json:"title,omitempty"`
		Status          string             `json:"status,omitempty"`
		Model           string             `json:"model,omitempty"`
		Error           string             `json:"error,omitempty"`
		OmittedMessages int                `json:"omitted_messages,omitempty"`
		Messages        []wireMsg          `json:"messages"`
		PendingRequests []t3PendingRequest `json:"pending_requests,omitempty"`
	}

	msgs := make([]wireMsg, 0, len(resp.Messages))
	for _, m := range resp.Messages {
		txt := t3ScrubMarkdown(m.Text, 8192)
		if txt == "" {
			continue
		}
		msgs = append(msgs, wireMsg{
			ID:        m.ID,
			Role:      m.Role,
			Text:      txt,
			Streaming: m.Streaming,
			UpdatedAt: m.UpdatedAt,
		})
	}

	model := resp.Thread.Model
	if model != "" && resp.Thread.ProviderInstanceID != "" {
		model = resp.Thread.ProviderInstanceID + "/" + model
	}
	errStr := ""
	if resp.Error != nil {
		errStr = t3Scrub(*resp.Error, 512)
	}
	p := wirePayload{
		Title:           t3Scrub(resp.Thread.Title, 256),
		Status:          resp.Thread.Status,
		Model:           t3Scrub(model, 256),
		Error:           errStr,
		OmittedMessages: resp.OmittedMessages,
		Messages:        msgs,
		PendingRequests: scrubPendingRequests(resp.PendingRequests),
	}

	marshalFit := func() (*string, bool) {
		b, err := json.Marshal(p)
		if err != nil {
			return nil, false
		}
		if len(b) <= limit {
			s := string(b)
			return &s, true
		}
		return nil, false
	}

	if s, ok := marshalFit(); ok {
		return s
	}

	// Ladder Step 1: drop oldest messages while tracking omitted_messages (always keep latest message + active streaming message).
	for len(p.Messages) > 1 {
		protectedIdx := len(p.Messages) - 1
		for i, m := range p.Messages {
			if m.Streaming {
				protectedIdx = i
				break
			}
		}
		if protectedIdx == 0 {
			break
		}
		drop := max(1, protectedIdx/2)
		p.Messages = p.Messages[drop:]
		p.OmittedMessages += drop
		if s, ok := marshalFit(); ok {
			return s
		}
	}

	// Ladder Step 2: truncate oversized remaining message(s) with TruncateMarkdownFenceSafe.
	for _, msgCap := range []int{4096, 2048, 1024, 512, 256, 128} {
		changed := false
		for i := range p.Messages {
			if len(p.Messages[i].Text) > msgCap {
				p.Messages[i].Text = TruncateMarkdownFenceSafe(p.Messages[i].Text, msgCap)
				changed = true
			}
		}
		if changed {
			if s, ok := marshalFit(); ok {
				return s
			}
		}
	}

	// Last-resort compaction: bound pending request prompts while preserving requests, metadata, and latest message.
	for i := range p.PendingRequests {
		p.PendingRequests[i].Prompt = agentobs.TruncateUTF8(p.PendingRequests[i].Prompt, 256)
		p.PendingRequests[i].Reason = agentobs.TruncateUTF8(p.PendingRequests[i].Reason, 128)
	}
	if s, ok := marshalFit(); ok {
		return s
	}
	return nil
}
