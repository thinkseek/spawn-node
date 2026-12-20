package agentexec

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"

	"github.com/thinkseek/spawn-node/artifacts"
	"github.com/thinkseek/spawn-node/internal/untar"
	"github.com/thinkseek/spawn-node/proto"
)

// A runtime-2 grant's context pack (inputs.context_digest, the one
// proto.ArtifactRoleContextPack artifact of that digest) reaches the
// engine in three verified steps:
//
//  1. the node fetches it into its CAS store (digest-verified) and copies
//     it, hashed again, to ContextPackFile in the job directory: outside
//     the jail's writable binds, so nothing in the jail can change it;
//  2. the jail binds ContextDir read-only (Launch.ContextDigest);
//  3. agent-wrap, after the checkout and before the engine starts, checks
//     the copy's digest once more, unpacks it (a plain tar: no link, no
//     device, no absolute or ".." name) into a fresh
//     <workspace>/.spawn/context and lists ContextExclude in the
//     workspace's .git/info/exclude, so the engine's own `git add -A`
//     never commits the context back. Any failure fails the launch before
//     the engine runs.
//
// On the way back agent-wrap refuses a history of which any commit has
// .spawn/context (checkNoContext: an exclude is advice, a .gitignore can
// undo it) and, after a clean exit, commits .spawn/handoff.json, alone of
// .spawn (stageHandoff).

// Artifacts fetches a grant's content-addressed inputs: the gate
// executor's fetcher and CAS store (executor.Executor.FetchArtifact).
type Artifacts interface {
	// FetchArtifact makes a present and digest-verified in the node's
	// store, kept from collection for holder until release, and returns
	// its path. A failed fetch is an *artifacts.Error.
	FetchArtifact(ctx context.Context, holder string, a proto.ArtifactURL) (path string, release func(), err error)
}

// ContextPackCapability is the spec versions key the node advertises for
// the context-pack grant path. The fleet gate (thinkseek/spawn
// schema.sql) dispatches a remote agent job carrying
// inputs.context_digest only when the node's spec versions map carries
// context-pack equal to "1": its predicate coalesces a missing key to
// the empty string and compares that to '1'. ContextPackVersion is the
// sole implemented version: the digest-verified pack staged at
// ContextPackFile and unpacked by agent-wrap (see the file comment).
const (
	ContextPackCapability = "context-pack"
	ContextPackVersion    = "1"
)

// MaxContextFiles bounds a context pack's entries (proto.MaxContextPackBytes
// its bytes, so its files' bytes too: a plain tar).
const MaxContextFiles = 10_000

// ContextExclude is the line agent-wrap keeps in the workspace's
// .git/info/exclude: .spawn/context below the work tree's top, nothing
// else of .spawn.
const (
	ContextExclude = ".spawn/context/"
	ReportExclude  = ".spawn/report.md"
)

// ContextDir is a job directory's context directory, bound read-only in
// the jail.
func ContextDir(dir string) string { return filepath.Join(dir, "context") }

// ContextPackFile is the context pack as the node staged it.
func ContextPackFile(dir string) string { return filepath.Join(ContextDir(dir), "pack.tar") }

// stageContext stages the grant's context pack, when its inputs name one,
// at ContextPackFile of the job directory, and returns its digest ("":
// no context pack).
func (j *Job) stageContext() (string, error) {
	a, ok, err := j.g.ContextPack(j.in.ContextDigest)
	if err != nil || !ok {
		return "", err
	}
	if j.e.cfg.Artifacts == nil {
		return "", errors.New("context pack: no artifact store on this node")
	}
	holder := "agent-" + j.g.JobID + "." + strconv.FormatUint(j.g.LeaseEpoch, 10) + ".context"
	src, release, err := j.e.cfg.Artifacts.FetchArtifact(j.ctx, holder, a)
	if err != nil {
		return "", fmt.Errorf("context pack: %w", err)
	}
	defer release()
	if err := stageContextPack(src, j.r2.dir, a.Digest); err != nil {
		return "", fmt.Errorf("context pack: %w", err)
	}
	return a.Digest, nil
}

// stageContextPack copies the stored pack src to ContextPackFile of the
// job directory jobDir (a fresh 0700 directory, the file 0400), refusing
// a copy whose digest is not digest (an *artifacts.Error with
// CodeDigestMismatch: the store's file changed after it was verified).
func stageContextPack(src, jobDir, digest string) error {
	in, err := openRegular(src)
	if err != nil {
		return err
	}
	defer in.Close()
	if err := os.Mkdir(ContextDir(jobDir), 0o700); err != nil {
		return err
	}
	dst := ContextPackFile(jobDir)
	out, err := os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o400)
	if err != nil {
		return err
	}
	got, err := hashPack(in, out)
	if cerr := out.Close(); err == nil {
		err = cerr
	}
	if err == nil && got != digest {
		err = &artifacts.Error{Code: artifacts.CodeDigestMismatch, Digest: digest, Err: fmt.Errorf("staged copy is %s", got)}
	}
	if err != nil {
		_ = os.Remove(dst)
		return err
	}
	return nil
}

// openRegular opens p for reading: never a symlink (at its last step),
// never a wait on a FIFO, a regular file.
func openRegular(p string) (*os.File, error) {
	f, err := os.OpenFile(p, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	if fi, err := f.Stat(); err != nil || !fi.Mode().IsRegular() {
		f.Close()
		return nil, fmt.Errorf("%s: not a regular file", p)
	}
	return f, nil
}

// hashPack copies r to w and returns its digest ("sha256:<hex>"); a pack
// over proto.MaxContextPackBytes is refused.
func hashPack(r io.Reader, w io.Writer) (string, error) {
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(w, h), io.LimitReader(r, proto.MaxContextPackBytes+1))
	if err != nil {
		return "", err
	}
	if n > proto.MaxContextPackBytes {
		return "", fmt.Errorf("over %d bytes", proto.MaxContextPackBytes)
	}
	return "sha256:" + hex.EncodeToString(h.Sum(nil)), nil
}

// unpackContext is agent-wrap's step (see above) in the workspace ws, just
// checked out: the pack at pack must hash to digest; it is unpacked into
// <ws>/.spawn/context, made now (a .spawn that is not a real directory,
// or a checkout that already has .spawn/context, is refused), and
// ContextExclude is kept in <ws>/.git/info/exclude.
func unpackContext(ws, pack, digest string) error {
	f, err := openRegular(pack)
	if err != nil {
		return err
	}
	defer f.Close()
	got, err := hashPack(f, io.Discard)
	if err != nil {
		return err
	}
	if got != digest {
		return fmt.Errorf("digest %s, want %s", got, digest)
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return err
	}
	r, err := os.OpenRoot(ws)
	if err != nil {
		return err
	}
	defer r.Close()
	if err := mkdirReal(r, ".spawn"); err != nil {
		return err
	}
	if err := r.Mkdir(".spawn/context", 0o700); err != nil {
		return fmt.Errorf("workspace .spawn/context (the checkout has one?): %w", err)
	}
	// Nothing else runs in the workspace yet: the directories just
	// checked and made stay what they are while the pack is unpacked.
	if err := untar.Extract(f, filepath.Join(ws, ".spawn", "context"),
		untar.Options{MaxBytes: proto.MaxContextPackBytes, MaxFiles: MaxContextFiles, NoSymlinks: true}); err != nil {
		return err
	}
	return excludeContext(r)
}

// mkdirReal makes the directory name below r (0700), or finds it there as
// a real directory, never a symlink to one.
func mkdirReal(r *os.Root, name string) error {
	fi, err := r.Lstat(name)
	if errors.Is(err, os.ErrNotExist) {
		return r.Mkdir(name, 0o700)
	}
	if err != nil {
		return err
	}
	if !fi.IsDir() {
		return fmt.Errorf("workspace %s: not a directory (%v)", name, fi.Mode().Type())
	}
	return nil
}

// maxExcludeBytes bounds the .git/info/exclude read.
const maxExcludeBytes = 1 << 20

// excludeContext keeps ContextExclude in the .git/info/exclude below the
// workspace r: added on a line of its own, newline-terminated, unless a
// line already says it (idempotent). .git/info is made when missing;
// .git, .git/info and the exclude file are never symlinks (checked just
// before: nothing else runs in the workspace yet).
func excludeContext(r *os.Root) error {
	return excludeGitPattern(r, ContextExclude)
}

func excludeWorkspacePattern(ws, pattern string) error {
	r, err := os.OpenRoot(ws)
	if err != nil {
		return err
	}
	defer r.Close()
	if fi, err := r.Lstat(".git"); err != nil || !fi.IsDir() {
		return nil
	}
	return excludeGitPattern(r, pattern)
}

func excludeGitPattern(r *os.Root, pattern string) error {
	if fi, err := r.Lstat(".git"); err != nil || !fi.IsDir() {
		return fmt.Errorf("workspace .git: not a directory (%v)", err)
	}
	if err := mkdirReal(r, ".git/info"); err != nil {
		return err
	}
	const name = ".git/info/exclude"
	if fi, err := r.Lstat(name); err == nil && !fi.Mode().IsRegular() {
		return fmt.Errorf("%s: not a regular file", name)
	} else if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	f, err := r.OpenFile(name, os.O_RDWR|os.O_CREATE|os.O_APPEND, 0o644)
	if err != nil {
		return err
	}
	b, err := io.ReadAll(io.LimitReader(f, maxExcludeBytes+1))
	if err == nil && len(b) > maxExcludeBytes {
		err = fmt.Errorf("%s: over %d bytes", name, maxExcludeBytes)
	}
	if err != nil {
		f.Close()
		return err
	}
	for l := range strings.SplitSeq(string(b), "\n") {
		if strings.TrimSpace(l) == pattern {
			return f.Close()
		}
	}
	line := pattern + "\n"
	if len(b) > 0 && b[len(b)-1] != '\n' {
		line = "\n" + line
	}
	_, err = f.WriteString(line)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	return err
}
