package agentexec

import (
	"fmt"
	"github.com/thinkseek/spawn-node/internal/targetcache"
	"os"
	"path/filepath"
)

func (o WrapOptions) seedTarget(ws string) {
	if o.TargetCache == "" {
		return
	}
	if _, err := targetcache.SeedForWorkspace(o.TargetCache, ws, o.ToolchainID); err != nil {
		fmt.Fprintf(o.Stderr, "spawn-node agent-wrap: target cache seed: %v\n", err)
	}
}
func (o WrapOptions) harvestTarget(ws string, exit, sig *int) {
	if o.TargetCache == "" || exit == nil || *exit != 0 || sig != nil {
		return
	}
	key, ok := targetcache.Key(ws, o.ToolchainID)
	if !ok || targetcache.Has(o.TargetCache, key) {
		return
	}
	target := filepath.Join(ws, "target")
	if fi, err := os.Lstat(filepath.Join(target, "debug", "deps")); err != nil || !fi.IsDir() {
		return
	}
	stage := filepath.Join(o.Out, ".target-seed", key)
	if err := targetcache.Prepare3pRO(target, stage, ws); err != nil {
		fmt.Fprintf(o.Stderr, "spawn-node agent-wrap: target cache stage: %v\n", err)
		_ = targetcache.RemoveTreeForced(stage)
		return
	}
	_ = os.WriteFile(filepath.Join(stage, ".manifest-key"), []byte(key+"\n"), 0o644)
}
func removeTargetSeed(outDir string) {
	_ = targetcache.RemoveTreeForced(filepath.Join(outDir, ".target-seed"))
}
func (e *Executor) commitTargetSeed(outDir string) {
	root := filepath.Join(outDir, ".target-seed")
	if _, err := os.Lstat(root); err != nil {
		return
	}
	defer targetcache.RemoveTreeForced(root)
	if e.cfg.TargetCache == "" {
		return
	}
	ents, _ := os.ReadDir(root)
	for _, ent := range ents {
		if ent.IsDir() {
			_, _ = targetcache.CommitStaged(e.cfg.TargetCache, ent.Name(), filepath.Join(root, ent.Name()))
		}
	}
}
