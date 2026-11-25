package sandbox

import (
	"bytes"
	"errors"
	"fmt"
	"strings"
)

// CheckStatus checks a /proc/<pid>/status text: every Cap* set zero and
// NoNewPrivs 1.
func CheckStatus(b []byte) error {
	want := map[string]bool{"CapInh:": false, "CapPrm:": false, "CapEff:": false, "CapBnd:": false, "CapAmb:": false, "NoNewPrivs:": false}
	for _, line := range bytes.Split(b, []byte("\n")) {
		f := strings.Fields(string(line))
		if len(f) != 2 {
			continue
		}
		if _, ok := want[f[0]]; !ok {
			continue
		}
		want[f[0]] = true
		if f[0] == "NoNewPrivs:" {
			if f[1] != "1" {
				return errors.New("NoNewPrivs is not 1")
			}
			continue
		}
		if strings.Trim(f[1], "0") != "" {
			return fmt.Errorf("%s %s after the drop", f[0], f[1])
		}
	}
	for k, seen := range want {
		if !seen && k != "CapAmb:" { // CapAmb exists from Linux 4.3
			return fmt.Errorf("%s missing from status", k)
		}
	}
	return nil
}
