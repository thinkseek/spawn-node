package agentexec

import (
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"syscall"

	"github.com/thinkseek/spawn-node/proto"
)

// gitSafety are git's options in the held workspace: no hook runs, no
// fsmonitor is started, and the repository is never taken for a bare one
// (whatever its config says).
var gitSafety = []string{"-c", "core.hooksPath=/dev/null", "-c", "core.fsmonitor=false", "-c", "core.bare=false"}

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

// checkGitDir fails unless gitDir is the .git pinned (pinned: its
// identity when the workspace was pinned) and valid (validateGitDir).
func checkGitDir(gitDir *os.File, pinned os.FileInfo) error {
	fi, err := gitDir.Stat()
	if err != nil {
		return err
	}
	if !fi.IsDir() || !os.SameFile(fi, pinned) {
		return errors.New(".git: not the directory pinned (swapped)")
	}
	return validateGitDir(gitDir)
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

// revPath is git's answer to rev-parse --path-format=absolute flag (one
// path), relative ones joined to base.
func revPath(git func(...string) ([]byte, error), flag, base string) (string, error) {
	out, err := git("rev-parse", "--path-format=absolute", flag)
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
		p = base + "/" + p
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
