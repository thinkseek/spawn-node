package agentexec

import (
	"crypto/sha256"
	"encoding/pem"
	"fmt"
	"strings"
	"testing"

	"github.com/thinkseek/spawn-node/agentobs"
)

func TestPR27ReviewOneColumnTab(t *testing.T) {
	payload := make([]byte, 97)
	for i := 0; i < len(payload); i += sha256.Size {
		sum := sha256.Sum256([]byte(fmt.Sprintf("review fixture %d", i)))
		copy(payload[i:], sum[:])
	}
	armor := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: payload})
	rows := strings.Split(strings.TrimSpace(string(armor)), "\n")
	body := rows[1 : len(rows)-1]
	for _, c := range []struct {
		name, left, right string
		start             int
	}{
		{"seven-digit-cat", "", "", 1_000_000},
		{"cat-in-a-box", "|", " |", 1},
	} {
		t.Run(c.name, func(t *testing.T) {
			view := make([]string, len(rows))
			for i, row := range rows {
				view[i] = fmt.Sprintf("%s%6d %s%s", c.left, c.start+i, row, c.right)
			}
			screens := []string{strings.Join(view[:2], "\n"), strings.Join(view[2:], "\n")}
			var prev string
			log := boundedTailBuffer{max: 64 << 10}
			for i, screen := range screens {
				log.Append(screenDelta(prev, screen))
				prev = screen
				summary := agentobs.TailUTF8(agentobs.RedactString(screen), agentobs.MaxSummaryBytes)
				for j, row := range body {
					if strings.Contains(summary, row) {
						t.Errorf("summary %d retained body row %d", i+1, j+1)
					}
				}
			}
			result := agentobs.RedactString(string(log.buf))
			for j, row := range body {
				if strings.Contains(result, row) {
					t.Errorf("result retained body row %d", j+1)
				}
			}
		})
	}
}
