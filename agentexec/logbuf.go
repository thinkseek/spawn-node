package agentexec

import (
	"strings"
	"unicode/utf8"

	"github.com/thinkseek/spawn-node/agentobs"
)

// boundedTailBuffer keeps the redacted, UTF-8-safe tail of an agent's log.
type boundedTailBuffer struct {
	max        int
	buf        []byte
	totalBytes int64
	truncated  bool
}

func (b *boundedTailBuffer) Append(line string) {
	if line == "" {
		return
	}
	clean := agentobs.RedactString(line)
	if !strings.HasSuffix(clean, "\n") {
		clean += "\n"
	}
	b.totalBytes += int64(len(clean))
	if b.max <= 0 {
		b.truncated = true
		return
	}
	if len(clean) >= b.max {
		tail := agentobs.TailUTF8(clean, b.max)
		if int64(len(clean)) > int64(len(tail)) || len(b.buf) > 0 {
			b.truncated = true
		}
		nb := make([]byte, len(tail), b.max)
		copy(nb, tail)
		b.buf = nb
		return
	}
	if len(b.buf)+len(clean) <= b.max {
		b.buf = append(b.buf, clean...)
		return
	}
	b.truncated = true
	combined := make([]byte, len(b.buf)+len(clean))
	copy(combined, b.buf)
	copy(combined[len(b.buf):], clean)
	drop := len(combined) - b.max
	for drop < len(combined) && !utf8.RuneStart(combined[drop]) {
		drop++
	}
	kept := combined[drop:]
	nb := make([]byte, len(kept), b.max)
	copy(nb, kept)
	b.buf = nb
}

// screenDelta is what cur adds after prev (the overlap of prev's tail and
// cur's head, else their common prefix, is dropped).
func screenDelta(prev, cur string) string {
	if cur == "" || prev == cur {
		return ""
	}
	if prev == "" {
		return cur
	}
	prevLines := strings.Split(strings.TrimSuffix(prev, "\n"), "\n")
	curLines := strings.Split(strings.TrimSuffix(cur, "\n"), "\n")

	maxOverlap := len(prevLines)
	if len(curLines) < maxOverlap {
		maxOverlap = len(curLines)
	}
	for k := maxOverlap; k > 0; k-- {
		match := true
		off := len(prevLines) - k
		for i := 0; i < k; i++ {
			if prevLines[off+i] != curLines[i] {
				match = false
				break
			}
		}
		if match {
			return strings.Join(curLines[k:], "\n")
		}
	}

	prefix := 0
	for prefix < len(prevLines) && prefix < len(curLines) && prevLines[prefix] == curLines[prefix] {
		prefix++
	}
	if prefix > 0 {
		return strings.Join(curLines[prefix:], "\n")
	}
	return cur
}
