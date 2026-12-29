//go:build unix && !linux

package targetcache

func walkStageDir(base string, comps []string, stageDir string) error {
	return walkStageDirRoot(base, comps, stageDir)
}
