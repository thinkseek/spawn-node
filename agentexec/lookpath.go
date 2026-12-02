package agentexec

import (
	"path/filepath"

	"github.com/thinkseek/spawn-node/sandbox"
)

// lookEngine resolves an engine binary in path (the engines' PATH), its
// symlinks followed.
func lookEngine(bin, path string) (string, error) {
	p, err := sandbox.LookPath(bin, []string{"PATH=" + path})
	if err != nil {
		return "", err
	}
	if real, err := filepath.EvalSymlinks(p); err == nil {
		return real, nil
	}
	return p, nil
}
