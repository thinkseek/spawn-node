//go:build linux

package sandbox

import (
	"fmt"
	"os"
	"strconv"
	"strings"
)

// raiseOOMScoreAdj raises the oom_score_adj at path (a
// /proc/<pid>/oom_score_adj file) to floor, never lowering it.
func raiseOOMScoreAdj(path string, floor int) error {
	b, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	cur, err := strconv.Atoi(strings.TrimSpace(string(b)))
	if err != nil {
		return fmt.Errorf("%s: %v", path, err)
	}
	if cur >= floor {
		return nil
	}
	return os.WriteFile(path, []byte(strconv.Itoa(floor)), 0)
}
