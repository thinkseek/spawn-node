//go:build linux

package executor

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/thinkseek/spawn-node/internal/testrepo"
	"github.com/thinkseek/spawn-node/proto"
)

// In the real sandbox the gate reads GateTimesDir, never writes it; a
// GateTimesDir the gate masks (below the node's home) is left out of the plan
// instead of failing the gate.
func TestGateTimesReadOnlyInSandbox(t *testing.T) {
	bwrapPath := requireNamespaceAndBwrap(t)
	gatePath := filepath.Dir(bwrapPath) + ":/data00/spawn-toolchain/bin:/usr/bin:/bin"
	const gate = `#!/bin/sh
if [ -z "$SPAWN_GATE_TIMES_READ_DIR" ]; then echo unset
else
	if echo x >"$SPAWN_GATE_TIMES_READ_DIR/probe" 2>/dev/null; then echo writable; else echo read-only; fi
	ls -R "$SPAWN_GATE_TIMES_READ_DIR"
fi
printf '{"v":1,"verdict":"accepted"}\n' >"$SPAWN_GATE_VERDICT"
`
	for _, tc := range []struct {
		rel   string
		bound bool
	}{{"gate-times", true}, {".spawn-node/gate-times", false}} {
		h := newNamespaceExecutorHarness(t, gatePath, "/data00/spawn-toolchain/bin", nil)
		h.exec.cfg.GateTimesDir = filepath.Join(h.exec.cfg.Home, filepath.FromSlash(tc.rel))
		writeFile(t, filepath.Join(h.exec.cfg.GateTimesDir, gateTimesRoot, "candidate.012.sh"), "1234")
		ctl := h.controller(fakeGate{}, map[string]testrepo.File{"scripts/rsi/gate.sh": {Body: gate, Exec: true}})
		g := h.grant(1, ctl, 60, func(g *proto.Grant) {
			g.Cost["tmpfs_mb"], g.Env["SPAWN_GATE_MIN_FREE_GB"] = 512, "0"
			delete(g.Env, "SPAWN_GATE_JOBS")
		})
		j, err := h.exec.Start(g, h.dir(g))
		must(t, err)
		h.wait(j.(*Job))
		meta, log := h.read(g)
		var m struct {
			VerdictRaw   *string `json:"verdict_raw"`
			WrapperError string  `json:"wrapper_error"`
		}
		must(t, json.Unmarshal([]byte(meta), &m))
		if m.VerdictRaw == nil || !strings.HasPrefix(*m.VerdictRaw, `{"v":1,"verdict":"accepted"}`) || m.WrapperError != "" {
			t.Fatalf("%s: the gate was not accepted: %s\n%s", tc.rel, meta, log)
		}
		want := "unset\n"
		if tc.bound {
			want = "read-only\n"
		}
		if !strings.HasPrefix(log, want) {
			t.Errorf("%s: gate saw %q, want it to start with %q", tc.rel, log, want)
		}
		if tc.bound && !strings.Contains(log, "candidate.012.sh") {
			t.Errorf("%s: the gate does not see the kept times: %q", tc.rel, log)
		}
		if b, err := os.ReadFile(filepath.Join(h.exec.cfg.GateTimesDir, gateTimesRoot, "candidate.012.sh")); err != nil || string(b) != "1234" {
			t.Errorf("%s: the kept times changed: %q, %v", tc.rel, b, err)
		}
	}
}
