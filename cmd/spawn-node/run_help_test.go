package main

import (
	"bytes"
	"strings"
	"testing"
)

// `spawn-node run --help` (and -h) prints run's usage with the reload
// outcomes to stdout and exits 0, without the missing-gateway error.
func TestRunHelpShowsReloadOutcomes(t *testing.T) {
	for _, flag := range []string{"--help", "-h"} {
		var out, errb bytes.Buffer
		if code := run([]string{"run", flag}, nil, &out, &errb); code != 0 {
			t.Fatalf("run %s exit %d, want 0; stderr=%s", flag, code, errb.String())
		}
		if strings.Contains(out.String()+errb.String(), "--gateway is required") {
			t.Fatalf("run %s printed the missing-gateway error", flag)
		}
		text := strings.Join(strings.Fields(out.String()), " ")
		for _, want := range []string{
			"spawn-node run --gateway <url>",
			"or an unknown top-level key, refuses the whole reload (config.reload_refused)",
			"an unknown field inside a typed nested object such as resources_total",
			"(config.reload_failed)",
			"-gateway string",
		} {
			if !strings.Contains(text, want) {
				t.Fatalf("run %s output lacks %q:\n%s", flag, want, out.String())
			}
		}
		refused := strings.Index(text, "config.reload_refused")
		nested := strings.Index(text, "nested object")
		failed := strings.Index(text, "config.reload_failed")
		if !(refused < nested && nested < failed) {
			t.Fatalf("run %s does not tie top-level keys to refused and nested fields to failed:\n%s", flag, out.String())
		}
	}
	// Without --help the gateway is still required (exit 2).
	var out, errb bytes.Buffer
	if code := run([]string{"run"}, nil, &out, &errb); code != exitUsage || !strings.Contains(errb.String(), "--gateway is required") {
		t.Fatalf("run without --gateway: exit %d, stderr %q", code, errb.String())
	}
}
