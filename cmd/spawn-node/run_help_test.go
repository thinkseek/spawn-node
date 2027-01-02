package main

import (
	"bytes"
	"strings"
	"testing"
)

// `spawn-node run --help` (and -h) prints run's usage to stdout and exits 0,
// while invoking `run` without `--gateway` exits with exitUsage.
func TestRunHelpCLIContract(t *testing.T) {
	for _, flag := range []string{"--help", "-h"} {
		var out, errb bytes.Buffer
		if code := run([]string{"run", flag}, nil, &out, &errb); code != 0 {
			t.Fatalf("run %s exit %d, want 0; stderr=%s", flag, code, errb.String())
		}
		if strings.TrimSpace(out.String()) == "" {
			t.Fatalf("run %s produced empty usage on stdout", flag)
		}
		if strings.Contains(out.String()+errb.String(), "--gateway is required") {
			t.Fatalf("run %s printed the missing-gateway error", flag)
		}
	}
	// Without --help the gateway is still required (exitUsage).
	var out, errb bytes.Buffer
	if code := run([]string{"run"}, nil, &out, &errb); code != exitUsage || !strings.Contains(errb.String(), "--gateway is required") {
		t.Fatalf("run without --gateway: exit %d, stderr %q", code, errb.String())
	}
}
