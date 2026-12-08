//go:build linux

package sandbox

import (
	"os"
	"path/filepath"
	"testing"
)

func TestRaiseOOMScoreAdjNeverLowers(t *testing.T) {
	for _, tc := range []struct{ cur, want string }{
		{"0\n", "500"},
		{"-300\n", "500"},
		{"500\n", "500\n"},
		{"800\n", "800\n"},
	} {
		p := filepath.Join(t.TempDir(), "oom_score_adj")
		if err := os.WriteFile(p, []byte(tc.cur), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := raiseOOMScoreAdj(p, GateOOMScoreAdj); err != nil {
			t.Fatal(err)
		}
		if b, _ := os.ReadFile(p); string(b) != tc.want {
			t.Fatalf("cur %q: got %q, want %q", tc.cur, b, tc.want)
		}
	}
	p := filepath.Join(t.TempDir(), "oom_score_adj")
	os.WriteFile(p, []byte("junk"), 0o600)
	if err := raiseOOMScoreAdj(p, GateOOMScoreAdj); err == nil {
		t.Fatal("unparsable score: want an error")
	}
	if err := raiseOOMScoreAdj(filepath.Join(t.TempDir(), "missing"), GateOOMScoreAdj); err == nil {
		t.Fatal("missing file: want an error")
	}
}

func TestRaiseOOMScoreAdjSelf(t *testing.T) {
	// Raising this process's own score needs no privilege; restore is
	// impossible without CAP_SYS_RESOURCE, so only check a no-op raise.
	if _, err := os.Stat("/proc/self/oom_score_adj"); err != nil {
		t.Skip("no /proc:", err)
	}
	if err := raiseOOMScoreAdj("/proc/self/oom_score_adj", -1000); err != nil {
		t.Fatalf("no-op raise: %v", err)
	}
}
