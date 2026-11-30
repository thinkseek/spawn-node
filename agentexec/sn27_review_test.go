package agentexec

import (
	"bytes"
	"encoding/pem"
	"fmt"
	"strings"
	"testing"

	"github.com/thinkseek/spawn-node/agentobs"
)

func TestPR27Review(t *testing.T) {
	const kind = "RSA PRIVATE KEY"
	const begin = "-----BEGIN " + kind + "-----"
	const end = "-----END " + kind + "-----"
	first := strings.Repeat("RkFL", 16)
	middle := strings.Repeat("U1lO", 16)
	last := strings.Repeat("Rk9V", 16)
	splitLog := func(screens ...string) string {
		var prev string
		log := boundedTailBuffer{max: 65536}
		for _, screen := range screens {
			log.Append(screenDelta(prev, screen))
			prev = screen
		}
		return agentobs.RedactString(string(log.buf))
	}
	clean := func(t *testing.T, where, got string, fakeRows ...string) {
		t.Helper()
		for i, row := range fakeRows {
			if strings.Contains(got, row) {
				t.Errorf("%s contains synthetic body row %d", where, i+1)
			}
		}
	}
	gutters := []struct{ name, format string }{
		{"cat-screen", "%6d  %s"}, {"bat", "%4d │ %s"}, {"grep-n", "%d:%s"},
		{"heavy-box", "┃ %[2]s ┃"}, {"double-box", "║ %[2]s ║"}, {"ascii-box", "| %[2]s |"},
	}
	for _, g := range gutters {
		t.Run(g.name, func(t *testing.T) {
			format := func(i int, line string) string {
				return fmt.Sprintf(g.format, i, line)
			}
			early := format(1, begin) + "\n" + format(2, first)
			tail := format(3, last) + "\n" + format(4, end)
			clean(t, "split log", splitLog(early, early+"\n"+tail), first, last)
			clean(t, "BEGIN-only", agentobs.RedactString(early), first)
			clean(t, "END-only", agentobs.RedactString(tail), last)
		})
	}
	t.Run("short-tail", func(t *testing.T) {
		payload := append(bytes.Repeat([]byte("S"), 48), bytes.Repeat([]byte("A"), 49)...)
		armor := pem.EncodeToMemory(&pem.Block{Type: kind, Bytes: payload})
		rows := strings.Split(strings.TrimSpace(string(armor)), "\n")
		view := func(from, to int) string {
			lines := make([]string, 0, to-from)
			for i := from; i < to; i++ {
				lines = append(lines, fmt.Sprintf("%6d→%s", i+1, rows[i]))
			}
			return strings.Join(lines, "\n")
		}
		clean(t, "BEGIN-only", agentobs.RedactString(view(0, 4)), rows[3])
		clean(t, "END-only", agentobs.RedactString(view(1, 5)), rows[1:4]...)
		clean(t, "split log", splitLog(view(0, 2), view(0, 5)), rows[1:4]...)
	})
	t.Run("middle-read", func(t *testing.T) {
		early := "│ " + begin + "\n│ " + first
		next := early + "\n│ " + middle
		full := next + "\n│ " + last + "\n│ " + end
		clean(t, "three-read log", splitLog(early, next, full), middle)
	})
	t.Run("non-key", func(t *testing.T) {
		const setting = "│ BuildMode=Debug │"
		for _, view := range []string{begin + "\n" + setting, setting + "\n" + end} {
			if got := agentobs.RedactString(view); !strings.Contains(got, setting) {
				t.Errorf("ordinary setting removed: got %q", got)
			}
		}
	})
}
