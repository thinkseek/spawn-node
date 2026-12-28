// Package mirror is the node's persistent bare mirror of one repository
// ($HOME/.spawn-node/repos/<repo>.git, section 3.4): bundles from the
// primary are unbundled into it (a cold node's baseline_bundle first, then
// the job's delta_bundle base..candidate), the last four bases it fetched
// are its warm_bases, and a job's repository is a restricted clone of it
// that shares no file with it.
package mirror

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
)

// MaxWarm is how many bases warm_bases lists.
const MaxWarm = 4

var (
	repoRE   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)
	commitRE = regexp.MustCompile(`^[0-9a-f]{40}$`)
	refRE    = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._/-]{0,127}$`)
)

// ValidCommit reports a full lowercase SHA-1 object id.
func ValidCommit(c string) bool { return commitRE.MatchString(c) }

// Mirror is one bare repository.
type Mirror struct {
	Dir string
	Git string // the git binary (default "git")

	mu sync.Mutex
}

// Open creates reposRoot/<repo>.git (git init --bare) if needed.
func Open(ctx context.Context, reposRoot, repo, gitBin string) (*Mirror, error) {
	if !repoRE.MatchString(repo) {
		return nil, fmt.Errorf("mirror: repository name %q", repo)
	}
	if gitBin == "" {
		gitBin = "git"
	}
	m := &Mirror{Dir: filepath.Join(reposRoot, repo+".git"), Git: gitBin}
	if _, err := os.Stat(filepath.Join(m.Dir, "HEAD")); err != nil {
		if err := os.MkdirAll(reposRoot, 0o700); err != nil {
			return nil, err
		}
		if _, err := m.run(ctx, "", "init", "--bare", "-q", m.Dir); err != nil {
			return nil, err
		}
	}
	return m, nil
}

// gitEnv isolates git from the user's and the system's configuration.
func gitEnv() []string {
	env := []string{"GIT_TERMINAL_PROMPT=0", "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=/dev/null", "LC_ALL=C"}
	for _, k := range []string{"PATH", "HOME"} {
		if v, ok := os.LookupEnv(k); ok {
			env = append(env, k+"="+v)
		}
	}
	return env
}

func (m *Mirror) run(ctx context.Context, dir string, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, m.Git, args...)
	if dir != "" {
		cmd.Dir = dir
	}
	cmd.Env = gitEnv()
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("git %s: %v: %s", strings.Join(args, " "), err, strings.TrimSpace(errb.String()))
	}
	return out.Bytes(), nil
}

func (m *Mirror) git(ctx context.Context, args ...string) ([]byte, error) {
	return m.run(ctx, "", append([]string{"--git-dir=" + m.Dir}, args...)...)
}

// Has reports whether commit is a commit object in the mirror.
func (m *Mirror) Has(ctx context.Context, commit string) bool {
	if !ValidCommit(commit) {
		return false
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.hasLocked(ctx, commit)
}

func (m *Mirror) hasLocked(ctx context.Context, commit string) bool {
	if !ValidCommit(commit) {
		return false
	}
	_, err := m.git(ctx, "cat-file", "-e", commit+"^{commit}")
	return err == nil
}

// Unbundle verifies a bundle against the mirror (its prerequisites must be
// present) and fetches every head it lists. The heads are not kept as
// refs: Keep names what must stay.
func (m *Mirror) Unbundle(ctx context.Context, bundle string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, err := m.git(ctx, "bundle", "verify", bundle); err != nil {
		return err
	}
	out, err := m.git(ctx, "bundle", "list-heads", bundle)
	if err != nil {
		return err
	}
	args := []string{"fetch", "-q", "--no-tags", bundle}
	n := 0
	sc := bufio.NewScanner(bytes.NewReader(out))
	for sc.Scan() {
		_, ref, ok := strings.Cut(strings.TrimSpace(sc.Text()), " ")
		if !ok || !(ref == "HEAD" || strings.HasPrefix(ref, "refs/")) {
			continue
		}
		args = append(args, fmt.Sprintf("+%s:refs/spawn/in/%d", ref, n))
		n++
	}
	if n == 0 {
		return errors.New("mirror: bundle lists no head")
	}
	if _, err := m.git(ctx, args...); err != nil {
		return err
	}
	return m.dropPrefix(ctx, "refs/spawn/in/")
}

func (m *Mirror) dropPrefix(ctx context.Context, prefix string) error {
	out, err := m.git(ctx, "for-each-ref", "--format=%(refname)", prefix)
	if err != nil {
		return err
	}
	var b strings.Builder
	for _, r := range strings.Fields(string(out)) {
		b.WriteString("delete " + r + "\n")
	}
	if b.Len() == 0 {
		return nil
	}
	cmd := exec.CommandContext(ctx, m.Git, "--git-dir="+m.Dir, "update-ref", "--stdin")
	cmd.Env = gitEnv()
	cmd.Stdin = strings.NewReader(b.String())
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("git update-ref: %v: %s", err, out)
	}
	return nil
}

// Keep points refs/spawn/<name> at commit so the objects survive git gc.
func (m *Mirror) Keep(ctx context.Context, name, commit string) error {
	if !refRE.MatchString(name) || strings.Contains(name, "..") || !ValidCommit(commit) {
		return fmt.Errorf("mirror: keep %q %q", name, commit)
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.keepLocked(ctx, name, commit)
}

func (m *Mirror) keepLocked(ctx context.Context, name, commit string) error {
	_, err := m.git(ctx, "update-ref", "refs/spawn/"+name, commit)
	return err
}

// Release deletes refs/spawn/<name>.
func (m *Mirror) Release(ctx context.Context, name string) error {
	if !refRE.MatchString(name) || strings.Contains(name, "..") {
		return fmt.Errorf("mirror: release %q", name)
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.releaseLocked(ctx, name)
}

func (m *Mirror) releaseLocked(ctx context.Context, name string) error {
	_, err := m.git(ctx, "update-ref", "-d", "refs/spawn/"+name)
	return err
}

func (m *Mirror) warmFile() string { return filepath.Join(m.Dir, "spawn-warm-bases") }

// WarmBases lists the last bases fetched, newest first, at most four, and
// only those still present.
func (m *Mirror) WarmBases(ctx context.Context) []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.warmBasesLocked(ctx)
}

func (m *Mirror) warmBasesLocked(ctx context.Context) []string {
	b, _ := os.ReadFile(m.warmFile())
	var out []string
	for _, c := range strings.Fields(string(b)) {
		if ValidCommit(c) && len(out) < MaxWarm && m.hasLocked(ctx, c) {
			out = append(out, c)
		}
	}
	return out
}

// MarkWarm puts base first in warm_bases (keeping it with a ref) and
// drops the oldest beyond four. It returns the bases dropped. The whole
// read-modify-write holds m.mu so concurrent jobs cannot race the warm
// list or leak refs/spawn/warm/* refs.
func (m *Mirror) MarkWarm(ctx context.Context, base string) ([]string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.hasLocked(ctx, base) {
		return nil, fmt.Errorf("mirror: base %s not present", base)
	}
	list := []string{base}
	var dropped []string
	for _, c := range m.warmBasesLocked(ctx) {
		if c == base {
			continue
		}
		if len(list) < MaxWarm {
			list = append(list, c)
		} else {
			dropped = append(dropped, c)
		}
	}
	if err := m.keepLocked(ctx, "warm/"+base, base); err != nil {
		return nil, err
	}
	tmp, err := os.CreateTemp(m.Dir, ".warm-*")
	if err != nil {
		return nil, err
	}
	_, werr := tmp.WriteString(strings.Join(list, "\n") + "\n")
	cerr := tmp.Close()
	if werr != nil || cerr != nil {
		os.Remove(tmp.Name())
		return nil, errors.Join(werr, cerr)
	}
	if err := os.Rename(tmp.Name(), m.warmFile()); err != nil {
		os.Remove(tmp.Name())
		return nil, err
	}
	for _, c := range dropped {
		_ = m.releaseLocked(ctx, "warm/"+c)
	}
	return dropped, nil
}

// CloneTo makes dst a new bare repository holding exactly the history of
// the named commits (refs/heads/<name> → commit). It is the restricted
// equivalent of `git clone --bare --no-hardlinks`: objects travel through
// upload-pack into a fresh pack, so dst shares no file with the mirror.
func (m *Mirror) CloneTo(ctx context.Context, dst string, heads map[string]string) error {
	if len(heads) == 0 {
		return errors.New("mirror: clone of nothing")
	}
	if _, err := m.run(ctx, "", "init", "--bare", "-q", dst); err != nil {
		return err
	}
	args := []string{"--git-dir=" + dst, "fetch", "-q", "--no-tags", m.Dir}
	for name, c := range heads {
		if !refRE.MatchString(name) || strings.Contains(name, "..") || !ValidCommit(c) {
			return fmt.Errorf("mirror: head %q %q", name, c)
		}
		args = append(args, "+"+c+":refs/heads/"+name)
	}
	_, err := m.run(ctx, "", args...)
	return err
}
