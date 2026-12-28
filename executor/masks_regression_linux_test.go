//go:build linux

package executor

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/thinkseek/spawn-node/cas"
	"github.com/thinkseek/spawn-node/internal/testrepo"
	"github.com/thinkseek/spawn-node/sandbox"
)

// P0-2: a real namespace gate with Root = Home/.spawn-node and
// WorkRoot = Root passes preflight and cannot read state/results/cas/
// raw-archive, while its own mirror stays readable and its controller
// inputs were populated before the masks were mounted.
func TestGatePlanDefaultRootRealSandboxHidesNodeData(t *testing.T) {
	requireUserNS(t)
	h := newHarness(t)
	home, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cas.RemoveTree(home) })
	root := filepath.Join(home, ".spawn-node")
	for _, d := range []string{"state", "cas", "results", "raw-archive", "agent-work", "target-cache", "controllers"} {
		if err := os.MkdirAll(filepath.Join(root, d), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	writeFile(t, filepath.Join(root, "state", "node.key"), "LEAK-state")
	writeFile(t, filepath.Join(root, "results", "r"), "LEAK-results")
	writeFile(t, filepath.Join(root, "cas", "secret"), "LEAK-cas")
	writeFile(t, filepath.Join(root, "raw-archive", "a"), "LEAK-raw")
	writeFile(t, filepath.Join(root, "controllers", "c"), "LEAK-ctl")
	h.exec.cfg.Home = home
	h.exec.cfg.Root = root
	h.exec.cfg.WorkRoot = root
	h.exec.cfg.StateDir = filepath.Join(root, "state")
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	h.exec.cfg.Launcher = sandbox.Namespace{Exe: exe}
	mirror := filepath.Join(root, "repos", "spawn.git")
	script := `#!/bin/sh
set -u
for p in "` + filepath.Join(root, "state", "node.key") + `" "` + filepath.Join(root, "results", "r") + `" "` + filepath.Join(root, "cas", "secret") + `" "` + filepath.Join(root, "raw-archive", "a") + `" "` + filepath.Join(root, "controllers", "c") + `"; do
  if cat "$p" 2>/dev/null; then echo "LEAK-PATH $p"; fi
done
[ -r "` + filepath.Join(mirror, "HEAD") + `" ] && echo MIRROR-OK || echo MIRROR-MISSING
printf '{"v":1,"verdict":"accepted"}\n' > "$SPAWN_GATE_VERDICT"
exit 0
`
	ctl := h.controller(fakeGate{}, map[string]testrepo.File{"scripts/rsi/gate.sh": {Body: script, Exec: true}})
	g := h.grant(1, ctl, 60, nil)
	j, err := h.exec.Start(g, h.dir(g))
	if err != nil {
		t.Fatal(err)
	}
	h.wait(j.(*Job))
	meta, log := h.read(g)
	var decoded struct {
		ExitCode     *int    `json:"exit_code"`
		VerdictRaw   *string `json:"verdict_raw"`
		WrapperError string  `json:"wrapper_error"`
	}
	if err := json.Unmarshal([]byte(meta), &decoded); err != nil {
		t.Fatalf("unmarshal meta %s: %v", meta, err)
	}
	if decoded.WrapperError != "" || decoded.ExitCode == nil || *decoded.ExitCode != 0 ||
		decoded.VerdictRaw == nil || !strings.Contains(*decoded.VerdictRaw, `"verdict":"accepted"`) {
		t.Fatalf("unexpected gate result meta=%s log=%s", meta, log)
	}
	if !strings.Contains(log, "MIRROR-OK") || strings.Contains(log, "LEAK") || strings.Contains(log, "MIRROR-MISSING") {
		t.Fatalf("gate visibility wrong: log=%s", log)
	}
}
