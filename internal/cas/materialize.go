package cas

import (
	"bytes"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

const (
	// MaxMaterializeDepth is the maximum allowed directory nesting depth.
	// The root tree is walked at depth 0; a directory tree at depth
	// MaxMaterializeDepth+1 is rejected. Capture and materialization enforce
	// the identical bound so every captured checkpoint is restorable.
	MaxMaterializeDepth       = 128
	maxMaterializeSymlinkHops = 40
)

// MaterializedGitlink describes a submodule gitlink directory placeholder created
// during tree materialization.
type MaterializedGitlink struct {
	Path string `json:"path"`
	OID  string `json:"oid"`
}

// MaterializeReport summarizes the strictly read-only materialization of a
// canonical spawn-tree-v1 root into a destination directory.
type MaterializeReport struct {
	CAS      string                `json:"cas"`
	Tree     string                `json:"tree"`
	Dest     string                `json:"dest"`
	Files    int                   `json:"files"`
	Dirs     int                   `json:"dirs"`
	Symlinks int                   `json:"symlinks"`
	Gitlinks []MaterializedGitlink `json:"gitlinks,omitempty"`
	Bytes    uint64                `json:"bytes"`
}

// SymlinkTarget records one symlink entry in a tree: its slash-separated
// root-relative path, the slash-separated path parts of its containing
// directory (empty for a root-level link), and its raw target normalized to
// slashes. Capture and materialization feed the same records to
// ValidateSymlinkTarget and ValidateSymlinkChains.
type SymlinkTarget struct {
	RelPath string
	Dir     []string
	Target  string
}

// MaterializeTree strictly verifies and materializes treeDigest into dest
// without modifying or deleting anything inside s.
//
// dest must either not exist (its immediate parent, if existing, must not be a
// symlink) or be an existing empty plain directory. Any verification,
// corruption, invalid name, or symlink escape error cleans up all partially
// created entries before returning the error.
func (s *Store) MaterializeTree(treeDigest Digest, dest string) (MaterializeReport, error) {
	return s.MaterializeTreeWithFiles(treeDigest, dest, s.copyMaterializeFile)
}

// MaterializeTreeWithFiles shares the verified tree walk and symlink checks
// with callers that install regular files differently. install must verify
// the file's digest and size and set its final permissions. Directories are
// created with the historical 0o755 mode (explicit Chmod, umask-independent).
func (s *Store) MaterializeTreeWithFiles(treeDigest Digest, dest string, install func(string, Digest, uint64, os.FileMode) error) (MaterializeReport, error) {
	return s.materializeTreeWithFiles(treeDigest, dest, install, 0o755)
}

// MaterializeTreeWithFilesAndDirMode is MaterializeTreeWithFiles but creates
// the destination root and every directory (including gitlink placeholders)
// with dirMode, applied via Chmod so the process umask cannot widen it.
// Callers restoring a private workspace pass 0o700.
func (s *Store) MaterializeTreeWithFilesAndDirMode(treeDigest Digest, dest string, install func(string, Digest, uint64, os.FileMode) error, dirMode os.FileMode) (MaterializeReport, error) {
	if dirMode == 0 {
		dirMode = 0o755
	}
	return s.materializeTreeWithFiles(treeDigest, dest, install, dirMode)
}

func (s *Store) materializeTreeWithFiles(treeDigest Digest, dest string, install func(string, Digest, uint64, os.FileMode) error, dirMode os.FileMode) (MaterializeReport, error) {
	if strings.TrimSpace(dest) == "" {
		return MaterializeReport{}, fmt.Errorf("%w: empty destination path", ErrBadName)
	}
	absDest, err := filepath.Abs(dest)
	if err != nil {
		return MaterializeReport{}, err
	}

	createdDest, err := prepareEmptyMaterializeDest(absDest, dirMode)
	if err != nil {
		return MaterializeReport{}, err
	}

	success := false
	defer func() {
		if !success {
			rollbackMaterializeDest(absDest, createdDest)
		}
	}()

	rep := MaterializeReport{
		CAS:  s.root,
		Tree: treeDigest.String(),
		Dest: absDest,
	}

	inStack := make(map[Digest]bool)
	var symlinks []SymlinkTarget

	if err := s.materializeDir(treeDigest, absDest, nil, 0, dirMode, inStack, &symlinks, &rep, install); err != nil {
		return MaterializeReport{}, err
	}
	if err := ValidateSymlinkChains(symlinks); err != nil {
		return MaterializeReport{}, err
	}

	success = true
	return rep, nil
}

func prepareEmptyMaterializeDest(absDest string, dirMode os.FileMode) (bool, error) {
	fi, err := os.Lstat(absDest)
	switch {
	case err == nil:
		if fi.Mode()&os.ModeSymlink != 0 || !fi.IsDir() {
			return false, fmt.Errorf("%w: %s", ErrNotPlain, absDest)
		}
		entries, rerr := os.ReadDir(absDest)
		if rerr != nil {
			return false, rerr
		}
		if len(entries) != 0 {
			return false, fmt.Errorf("%w: %s", ErrDestNotEmpty, absDest)
		}
		return false, nil

	case os.IsNotExist(err):
		parent := filepath.Dir(absDest)
		if pfi, perr := os.Lstat(parent); perr == nil {
			if pfi.Mode()&os.ModeSymlink != 0 || !pfi.IsDir() {
				return false, fmt.Errorf("%w: %s", ErrNotPlain, parent)
			}
		} else if !os.IsNotExist(perr) {
			return false, perr
		}
		if err := os.MkdirAll(absDest, dirMode); err != nil {
			return false, err
		}
		if err := os.Chmod(absDest, dirMode); err != nil {
			_ = os.RemoveAll(absDest)
			return false, err
		}
		cfi, cerr := os.Lstat(absDest)
		if cerr != nil {
			_ = os.RemoveAll(absDest)
			return false, cerr
		}
		if cfi.Mode()&os.ModeSymlink != 0 || !cfi.IsDir() {
			return false, fmt.Errorf("%w: %s", ErrNotPlain, absDest)
		}
		return true, nil

	default:
		return false, err
	}
}

func rollbackMaterializeDest(absDest string, createdDest bool) {
	if createdDest {
		_ = os.RemoveAll(absDest)
		return
	}
	entries, err := os.ReadDir(absDest)
	if err != nil {
		return
	}
	for _, entry := range entries {
		_ = os.RemoveAll(filepath.Join(absDest, entry.Name()))
	}
}

func (s *Store) materializeDir(
	treeDigest Digest,
	curDir string,
	relParts []string,
	depth int,
	dirMode os.FileMode,
	inStack map[Digest]bool,
	symlinks *[]SymlinkTarget,
	rep *MaterializeReport,
	install func(string, Digest, uint64, os.FileMode) error,
) error {
	if depth > MaxMaterializeDepth {
		return fmt.Errorf("%w: tree depth exceeds %d", ErrBadFormat, MaxMaterializeDepth)
	}
	if inStack[treeDigest] {
		return fmt.Errorf("%w: cycle in tree %s", ErrBadFormat, treeDigest)
	}
	inStack[treeDigest] = true
	defer delete(inStack, treeDigest)

	tree, err := s.ReadTree(treeDigest)
	if err != nil {
		return err
	}

	for _, entry := range tree.Entries {
		nameStr := string(entry.Name)
		if !IsValidEntryName(entry.Name) || !filepath.IsLocal(nameStr) || filepath.Base(nameStr) != nameStr {
			return fmt.Errorf("%w: invalid entry name %q", ErrBadFormat, entry.Name)
		}
		childPath := filepath.Join(curDir, nameStr)
		childRelParts := append(slices.Clone(relParts), nameStr)
		childRelSlash := strings.Join(childRelParts, "/")

		if _, lerr := os.Lstat(childPath); lerr == nil {
			return fmt.Errorf("%w: duplicate destination path %s", ErrBadFormat, childRelSlash)
		} else if !os.IsNotExist(lerr) {
			return lerr
		}

		switch entry.Kind {
		case TreeEntryFile, TreeEntryExecutable:
			perm := os.FileMode(0o644)
			if entry.Kind == TreeEntryExecutable {
				perm = 0o755
			}
			if err := install(childPath, FromRawSHA256(entry.ID), entry.Size, perm); err != nil {
				return err
			}
			rep.Files++
			rep.Bytes += entry.Size

		case TreeEntryDir:
			if err := os.Mkdir(childPath, dirMode); err != nil {
				return err
			}
			if err := os.Chmod(childPath, dirMode); err != nil {
				return err
			}
			rep.Dirs++
			if err := s.materializeDir(FromRawSHA256(entry.ID), childPath, childRelParts, depth+1, dirMode, inStack, symlinks, rep, install); err != nil {
				return err
			}

		case TreeEntrySymlink:
			targetBytes, err := s.ReadBlob(FromRawSHA256(entry.ID))
			if err != nil {
				return err
			}
			if uint64(len(targetBytes)) != entry.Size {
				return fmt.Errorf("%w: symlink %s byte size %d != entry size %d", ErrCorruptIndex, childRelSlash, len(targetBytes), entry.Size)
			}
			if err := ValidateSymlinkTarget(relParts, targetBytes); err != nil {
				return fmt.Errorf("%w: %s -> %q", err, childRelSlash, string(targetBytes))
			}
			targetStr := string(targetBytes)
			if err := os.Symlink(targetStr, childPath); err != nil {
				return err
			}
			*symlinks = append(*symlinks, SymlinkTarget{
				RelPath: childRelSlash,
				Dir:     slices.Clone(relParts),
				Target:  filepath.ToSlash(targetStr),
			})
			rep.Symlinks++

		case TreeEntryGitlink:
			oid, ok := entry.GitlinkOID()
			if !ok {
				return fmt.Errorf("%w: invalid gitlink entry %s", ErrBadFormat, childRelSlash)
			}
			if err := os.Mkdir(childPath, dirMode); err != nil {
				return err
			}
			if err := os.Chmod(childPath, dirMode); err != nil {
				return err
			}
			rep.Gitlinks = append(rep.Gitlinks, MaterializedGitlink{
				Path: childRelSlash,
				OID:  hex.EncodeToString(oid),
			})

		default:
			return fmt.Errorf("%w: unsupported tree entry kind %q", ErrBadFormat, entry.Kind)
		}
	}
	return nil
}

func (s *Store) copyMaterializeFile(path string, digest Digest, size uint64, perm os.FileMode) error {
	f, err := createExclusiveNoFollow(path, perm)
	if err != nil {
		return err
	}
	defer f.Close()
	n, err := s.StreamBlob(digest, f)
	if err != nil {
		return err
	}
	if n != size {
		return fmt.Errorf("%w: blob %s byte size %d != entry size %d", ErrCorruptIndex, path, n, size)
	}
	if err := f.Chmod(perm); err != nil {
		return err
	}
	return f.Close()
}

// ValidateSymlinkTarget applies the fail-closed containment rule shared by
// capture and materialization. dirParts are the slash-separated path parts
// of the directory containing the link (nil for a root-level link). It
// rejects empty/NUL targets, absolute or volume-qualified targets, and any
// ".." segment that would climb above the containing root.
func ValidateSymlinkTarget(dirParts []string, target []byte) error {
	if len(target) == 0 || bytes.IndexByte(target, 0) >= 0 {
		return ErrSymlinkEscape
	}
	path := string(target)
	if filepath.VolumeName(path) != "" || strings.HasPrefix(filepath.ToSlash(path), "/") {
		return ErrSymlinkEscape
	}
	depth := len(dirParts)
	for _, seg := range strings.Split(filepath.ToSlash(path), "/") {
		switch seg {
		case "", ".":
		case "..":
			depth--
			if depth < 0 {
				return ErrSymlinkEscape
			}
		default:
			depth++
		}
	}
	return nil
}

// ValidateSymlinkChains walks every recorded symlink target, expanding chains
// through in-tree symlinks, and rejects targets that escape the tree root or
// hop in a loop beyond maxMaterializeSymlinkHops. MaterializeTree runs this
// after creating all links; capture runs it before PutSnapshot so a
// checkpoint that restore would reject is never saved or uploaded.
func ValidateSymlinkChains(symlinks []SymlinkTarget) error {
	symMap := make(map[string]string, len(symlinks))
	for _, sym := range symlinks {
		symMap[sym.RelPath] = sym.Target
	}
	for _, sym := range symlinks {
		cur := slices.Clone(sym.Dir)
		rem := strings.Split(sym.Target, "/")
		hops := 0
		for i := 0; i < len(rem); i++ {
			seg := rem[i]
			switch seg {
			case "", ".":
				continue
			case "..":
				if len(cur) == 0 {
					return fmt.Errorf("%w: symlink chain at %s", ErrSymlinkEscape, sym.RelPath)
				}
				cur = cur[:len(cur)-1]
			default:
				cand := append(slices.Clone(cur), seg)
				candKey := strings.Join(cand, "/")
				if target, isSym := symMap[candKey]; isSym {
					hops++
					if hops > maxMaterializeSymlinkHops {
						return fmt.Errorf("%w: symlink loop at %s", ErrSymlinkEscape, sym.RelPath)
					}
					if len(target) == 0 || target[0] == '/' || filepath.IsAbs(target) {
						return fmt.Errorf("%w: chained symlink %s", ErrSymlinkEscape, candKey)
					}
					expanded := strings.Split(target, "/")
					rest := rem[i+1:]
					nextRem := make([]string, 0, len(expanded)+len(rest))
					nextRem = append(nextRem, expanded...)
					nextRem = append(nextRem, rest...)
					rem = nextRem
					i = -1
					continue
				}
				cur = cand
			}
		}
	}
	return nil
}

// IsErrSymlinkEscape reports whether err is or wraps ErrSymlinkEscape.
func IsErrSymlinkEscape(err error) bool {
	return errors.Is(err, ErrSymlinkEscape)
}
