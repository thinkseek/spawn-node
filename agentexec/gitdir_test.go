package agentexec

import (
	"slices"
	"strings"
	"testing"
)

// N252 round 26 (git 2.20.1 in the jail): revPath never passes
// --path-format (an older git prints it back as an answer); a relative
// answer (--git-common-dir) is joined to the work tree; one with more
// than one line, or relative with nothing to join, is refused.
func TestRevPathNoPathFormat(t *testing.T) {
	var calls [][]string
	answer := map[string]string{"--show-toplevel": "/w/top\n", "--git-common-dir": ".git\n", "--absolute-git-dir": "/w/top/.git\n"}
	git := func(args ...string) ([]byte, error) {
		calls = append(calls, slices.Clone(args))
		return []byte(answer[args[len(args)-1]]), nil
	}
	for flag, want := range map[string]string{"--show-toplevel": "/w/top", "--git-common-dir": "/w/top/.git", "--absolute-git-dir": "/w/top/.git"} {
		if p, err := revPath(git, flag, "/w/top"); err != nil || p != want {
			t.Errorf("%s: %q %v, want %s", flag, p, err, want)
		}
	}
	for _, c := range calls {
		if len(c) != 2 || c[0] != "rev-parse" || slices.ContainsFunc(c, func(a string) bool { return strings.HasPrefix(a, "--path-format") }) {
			t.Errorf("git %v", c)
		}
	}
	if _, err := revPath(git, "--git-common-dir", ""); err == nil {
		t.Error("a relative answer with no work tree passed")
	}
	old := func(...string) ([]byte, error) { return []byte("--path-format=absolute\n/w/top\n"), nil }
	if _, err := revPath(old, "--show-toplevel", ""); err == nil {
		t.Error("a two-line answer passed")
	}
}
