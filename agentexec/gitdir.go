package agentexec

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"

	"github.com/thinkseek/spawn-node/proto"
)

// gitSafety are git's options in the held workspace: no hook runs, no
// fsmonitor is started, the repository is never taken for a bare one
// (whatever its config says), no attributes file outside it is read, no
// pager nor external diff runs, and no ext:: transport.
var gitSafety = []string{"-c", "core.hooksPath=/dev/null", "-c", "core.fsmonitor=false", "-c", "core.bare=false",
	"-c", "core.attributesFile=/dev/null", "-c", "core.pager=cat", "-c", "diff.external=", "-c", "protocol.ext.allow=never"}

// gitIdentityEnv are the only GIT_* variables the hand-back's git
// inherits: who the commit is by.
var gitIdentityEnv = []string{"GIT_AUTHOR_NAME", "GIT_AUTHOR_EMAIL", "GIT_COMMITTER_NAME", "GIT_COMMITTER_EMAIL"}

// handBackGitEnv is environ for the hand-back's git: every GIT_* variable
// dropped but gitIdentityEnv (each other one redirects git to another
// repository, index, object store or configuration, runs a program, or
// changes what a pathspec means), and HOME and XDG_CONFIG_HOME pointed
// at /dev/null (git before 2.32 reads its global configuration there,
// whatever GIT_CONFIG_GLOBAL says); no system or global configuration, no
// system attributes, no prompt.
func handBackGitEnv(environ []string) []string {
	var out []string
	for _, kv := range environ {
		k, _, _ := strings.Cut(kv, "=")
		if k == "HOME" || k == "XDG_CONFIG_HOME" || strings.HasPrefix(k, "GIT_") && !slices.Contains(gitIdentityEnv, k) {
			continue
		}
		out = append(out, kv)
	}
	return append(out, "HOME=/dev/null", "XDG_CONFIG_HOME=/dev/null",
		"GIT_TERMINAL_PROMPT=0", "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=/dev/null", "GIT_ATTR_NOSYSTEM=1")
}

// gitInternals are the entries of a .git git reads its repository through:
// none may be a symlink (it would send git to another repository's
// objects, refs or config); objects and refs, when there, are directories.
var gitInternals = []string{"HEAD", "index", "config", "objects", "refs", "packed-refs", "logs", "info"}

// validateGitDir fails unless the held .git (gitDir) has no commondir
// (which would make another repository its common directory) and none of
// gitInternals is a symlink, objects and refs directories. Each entry is
// opened below the descriptor, never followed nor waited on; any failure
// other than an entry not there fails it.
func validateGitDir(gitDir *os.File) error {
	open := func(name string) (*os.File, error) {
		return openAt(gitDir, name, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK)
	}
	switch f, err := open("commondir"); {
	case err == nil:
		f.Close()
		return errors.New(".git/commondir: another repository's common directory")
	case !errors.Is(err, os.ErrNotExist):
		return fmt.Errorf(".git/commondir: %w", err)
	}
	for _, name := range gitInternals {
		f, err := open(name)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return fmt.Errorf(".git/%s (a symlink?): %w", name, err)
		}
		fi, err := f.Stat()
		f.Close()
		if err != nil {
			return err
		}
		if (name == "objects" || name == "refs") && !fi.IsDir() {
			return fmt.Errorf(".git/%s: not a directory", name)
		}
	}
	return nil
}

// checkGitDir fails unless g (.git opened again) is the .git held, and
// that is valid (validateGitDir).
func checkGitDir(g, held *os.File) error {
	fi, err := g.Stat()
	if err != nil {
		return err
	}
	hi, err := held.Stat()
	if err != nil {
		return err
	}
	if !fi.IsDir() || !os.SameFile(fi, hi) {
		return errors.New(".git: not the directory held (swapped)")
	}
	return validateGitDir(held)
}

// sameRoot fails unless r is the directory f.
func sameRoot(r *os.Root, f *os.File) error {
	ri, err := r.Stat(".")
	if err != nil {
		return err
	}
	fi, err := f.Stat()
	if err != nil {
		return err
	}
	if !os.SameFile(ri, fi) {
		return errors.New(".git: not the directory held")
	}
	return nil
}

// restoreGit puts the .git held back as checked out before the
// hand-back's git: its config the clean one (written beside it, then
// renamed over it, below the .git held: gitRoot), info/attributes
// removed. No filter, diff driver, include or other setting the engine
// wrote there runs. The .git is checked (checkGit) before and after.
func (w *workspace) restoreGit() error {
	if err := w.checkGit(); err != nil {
		return err
	}
	r, err := w.gitRoot()
	if err != nil {
		return fmt.Errorf("workspace .git: %w", err)
	}
	defer r.Close()
	if fi, err := r.Lstat("config"); err == nil && !fi.Mode().IsRegular() {
		return errors.New(".git/config: not a regular file")
	} else if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	const tmp = "config.spawn-clean"
	if err := r.Remove(tmp); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	f, err := r.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	_, err = f.Write(w.cleanConfig)
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = r.Rename(tmp, "config")
	}
	if err != nil {
		return fmt.Errorf(".git/config: %w", err)
	}
	if err := r.Remove("info/attributes"); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf(".git/info/attributes: %w", err)
	}
	return w.checkGit()
}

// sameAs fails unless p (git's answer), not followed, is the directory f.
func sameAs(f *os.File, p string) error {
	li, err := os.Lstat(p)
	if err != nil {
		return err
	}
	fi, err := f.Stat()
	if err != nil {
		return err
	}
	if !li.IsDir() || !os.SameFile(li, fi) {
		return fmt.Errorf("%s: not the directory held", p)
	}
	return nil
}

// revPath is git's answer to rev-parse flag (one path), a relative one
// (--git-common-dir may be) joined to base. Never --path-format (git
// 2.31): an older git prints it back as an answer.
func revPath(git func(...string) ([]byte, error), flag, base string) (string, error) {
	out, err := git("rev-parse", flag)
	if err != nil {
		return "", err
	}
	p := strings.TrimSpace(string(out))
	if p == "" || strings.Contains(p, "\n") {
		return "", fmt.Errorf("rev-parse %s: %q", flag, p)
	}
	if !strings.HasPrefix(p, "/") {
		if base == "" {
			return "", fmt.Errorf("rev-parse %s: %q not absolute", flag, p)
		}
		p = filepath.Join(base, p)
	}
	return p, nil
}

// readGitHeadFD is the commit HEAD names below the held .git (gitDir): a
// commit id, or a ref (loose, else packed), at most a few hops; every
// step opened below the descriptor, never followed (openDirAt,
// openFileAt).
func readGitHeadFD(gitDir *os.File) (string, error) {
	b, err := readAtPath(gitDir, "HEAD")
	for hop := 0; err == nil && hop < 5; hop++ {
		s := strings.TrimSpace(string(b))
		ref, ok := strings.CutPrefix(s, "ref: ")
		if !ok {
			if proto.IsLowerHex(s, 40) {
				return s, nil
			}
			return "", fmt.Errorf("HEAD %q", s)
		}
		if b, err = readAtPath(gitDir, ref); errors.Is(err, os.ErrNotExist) {
			b, err = packedRefFD(gitDir, ref)
		}
	}
	if err == nil {
		err = errors.New("HEAD: too many refs")
	}
	return "", err
}

// readAtPath reads the regular file rel (slash-separated, below dir), each
// step opened below the last, never followed; at most 1 MiB.
func readAtPath(dir *os.File, rel string) ([]byte, error) {
	parts := strings.Split(rel, "/")
	cur := dir
	for _, p := range parts[:len(parts)-1] {
		next, err := openDirAt(cur, p)
		if cur != dir {
			cur.Close()
		}
		if err != nil {
			return nil, err
		}
		cur = next
	}
	f, err := openFileAt(cur, parts[len(parts)-1])
	if cur != dir {
		cur.Close()
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("%s: not a regular file", rel)
	}
	return io.ReadAll(io.LimitReader(f, 1<<20))
}

// packedRefFD is ref's line in the held .git's packed-refs, as a ref file
// would hold it.
func packedRefFD(gitDir *os.File, ref string) ([]byte, error) {
	b, err := readAtPath(gitDir, "packed-refs")
	if err != nil {
		return nil, err
	}
	for l := range strings.SplitSeq(string(b), "\n") {
		if id, name, ok := strings.Cut(l, " "); ok && name == ref {
			return []byte(id), nil
		}
	}
	return nil, fmt.Errorf("ref %s: %w", ref, os.ErrNotExist)
}
