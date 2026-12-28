package agentexec

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/thinkseek/spawn-node/internal/targetcache"
	"github.com/thinkseek/spawn-node/tiers"
)

func (o WrapOptions) seedTarget(ws string) {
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
	if fi, err := os.Lstat(filepath.Join(ws, "target", "debug", "deps")); err != nil || !fi.IsDir() {
		return
	}
	stage := filepath.Join(o.Out, ".target-seed", key)
	if err := targetcache.Prepare3pRO(filepath.Join(ws, "target"), stage, ws); err != nil {
		fmt.Fprintf(o.Stderr, "spawn-node agent-wrap: target cache stage: %v\n", err)
		targetcache.RemoveTreeForced(stage)
	}
}
func removeTargetSeed(outDir string) {
	targetcache.RemoveTreeForced(filepath.Join(outDir, ".target-seed"))
}

// commitTargetSeed commits the seeded target cache of a settled job. out
// is agent-writable while the job runs, so out and .target-seed are pinned
// as directories and the only entry accepted is the expected cache key for
// this job: a symlink or another entry is refused, never traversed.
func (j *Job) commitTargetSeed() {
	st := j.r2
	if st == nil || j.e.cfg.TargetCache == "" {
		return
	}
	ws := filepath.Join(ScratchDir(st.dir, st.ask.Tier), "ws")
	if st.snapshotDir != "" {
		ws = st.snapshotDir
	}
	key, ok := targetcache.Key(ws, st.toolchainID)
	if !ok {
		j.e.commitTargetSeed(OutDir(st.dir), "")
		return
	}
	j.e.commitTargetSeed(OutDir(st.dir), key)
}

func (e *Executor) commitTargetSeed(outDir string, expected ...string) {
	out, err := os.OpenRoot(filepath.Clean(outDir))
	if err != nil {
		return
	}
	defer out.Close()
	fi, err := out.Lstat(".target-seed")
	if err != nil {
		return
	}
	if fi.Mode()&os.ModeSymlink != 0 || !fi.IsDir() {
		_ = out.Remove(".target-seed")
		return
	}
	root := filepath.Join(filepath.Clean(outDir), ".target-seed")
	// The caller commits only once settled; still bound cleanup to the
	// verified directory (RemoveTreeForced never descends a symlink).
	defer targetcache.RemoveTreeForced(root)
	if e.cfg.TargetCache == "" {
		return
	}
	key := ""
	if len(expected) > 0 {
		key = expected[0]
	} else {
		key = e.expectedTargetKey(outDir)
	}
	if key == "" || key == "." || key == ".." || strings.ContainsAny(key, "/\x00") {
		return
	}
	seed, err := out.OpenRoot(".target-seed")
	if err != nil {
		return
	}
	defer seed.Close()
	sfi, err := seed.Lstat(key)
	if err != nil || sfi.Mode()&os.ModeSymlink != 0 || !sfi.IsDir() {
		return
	}
	_, _ = targetcache.CommitStaged(e.cfg.TargetCache, key, filepath.Join(root, key))
}

// expectedTargetKey derives the job's cache key from the workspace layout
// for direct callers that do not pass the key harvested by the job.
func (e *Executor) expectedTargetKey(outDir string) string {
	jobDir := filepath.Dir(filepath.Clean(outDir))
	tc := ""
	if e.cfg.ToolchainID != nil {
		tc = e.cfg.ToolchainID()
	}
	for _, ws := range []string{
		filepath.Join(jobDir, "snapshot"),
		filepath.Join(jobDir, tiers.L0.String(), "ws"),
		filepath.Join(jobDir, tiers.L1.String(), "ws"),
	} {
		fi, err := os.Lstat(ws)
		if err != nil || fi.Mode()&os.ModeSymlink != 0 || !fi.IsDir() {
			continue
		}
		if key, ok := targetcache.Key(ws, tc); ok {
			return key
		}
	}
	return ""
}
