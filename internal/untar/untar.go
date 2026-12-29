// Package untar extracts the deterministic ustar packs the primary makes
// (controller packs, registry packs, context packs) transparently handling
// gzip-compressed tar streams (.tar.gz) as well as plain tar streams,
// without trusting their paths: no absolute name, no ".." segment, no link
// that leaves the root, no device, FIFO or sparse file, and a cap on the
// total size.
package untar

import (
	"archive/tar"
	"bufio"
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"strings"
)

// maxGzipTrailing bounds unread tar EOF padding drained inside a gzip stream
// so gzip trailer verification reaches EOF without risking unbounded reads.
const maxGzipTrailing = 1 << 20

// Options bound one extraction.
type Options struct {
	MaxBytes int64 // total regular-file bytes (0: 4 GiB)
	MaxFiles int   // entries (0: 1 000 000)
	// NoSymlinks refuses every symbolic link, even one inside the root.
	NoSymlinks bool
	// AllowHardlinks permits tar.TypeLink entries whose cleaned target stays
	// strictly inside dst and refers to an existing regular file (never a symlink).
	AllowHardlinks bool
}

// Extract writes the tar (or gzip-compressed tar) stream r under dst, which
// must exist and be empty or hold only directories the stream also names.
func Extract(r io.Reader, dst string, opt Options) error {
	if opt.MaxBytes == 0 {
		opt.MaxBytes = 4 << 30
	}
	if opt.MaxFiles == 0 {
		opt.MaxFiles = 1_000_000
	}
	br := bufio.NewReaderSize(r, 64<<10)
	var src io.Reader = br
	var gr *gzip.Reader
	magic, err := br.Peek(2)
	if err == nil && len(magic) == 2 && magic[0] == 0x1f && magic[1] == 0x8b {
		gr, err = gzip.NewReader(br)
		if err != nil {
			return fmt.Errorf("untar: %w", err)
		}
		defer func() {
			if gr != nil {
				_ = gr.Close()
			}
		}()
		src = gr
	} else if err != nil && !errors.Is(err, io.EOF) {
		return fmt.Errorf("untar: %w", err)
	}
	tr := tar.NewReader(src)
	var total int64
	buf := make([]byte, 64<<10)
	symlinks := map[string]string{}
	var symlinkOrder []string
	for n := 0; ; n++ {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			if gr != nil {
				// tar.Reader stops at the first zero block, so drain any
				// remaining tar EOF block(s) to hit gzip EOF and verify
				// the gzip trailer CRC32/ISIZE before closing.
				trailing, derr := io.CopyBuffer(io.Discard, io.LimitReader(gr, maxGzipTrailing+1), buf)
				cerr := gr.Close()
				gr = nil
				if derr != nil {
					return fmt.Errorf("untar: %w", derr)
				}
				if trailing > maxGzipTrailing {
					return errors.New("untar: trailing gzip data over cap")
				}
				if cerr != nil {
					return fmt.Errorf("untar: %w", cerr)
				}
			}
			if err := validateSymlinkChains(symlinks, symlinkOrder); err != nil {
				return err
			}
			return nil
		}
		if err != nil {
			return fmt.Errorf("untar: %w", err)
		}
		if n >= opt.MaxFiles {
			return errors.New("untar: too many entries")
		}
		name, err := cleanName(h.Name)
		if err != nil {
			return err
		}
		if err := checkNotSparse(h); err != nil {
			return err
		}
		// Every header, whatever its type, is charged against MaxBytes before
		// any payload can be skipped or extracted; compared before adding
		// since total+h.Size may overflow.
		if h.Size < 0 || h.Size > opt.MaxBytes-total {
			return errors.New("untar: over the size cap")
		}
		total += h.Size
		if name == "" {
			if h.Size != 0 {
				return errors.New("untar: unnamed entry carries a payload")
			}
			continue // "./"
		}
		switch h.Typeflag {
		case tar.TypeReg, tar.TypeRegA, tar.TypeXHeader, tar.TypeXGlobalHeader:
		default:
			if h.Size != 0 {
				return fmt.Errorf("untar: %s: non-regular entry %q carries %d bytes", h.Name, h.Typeflag, h.Size)
			}
		}
		target := filepath.Join(dst, filepath.FromSlash(name))
		if err := checkParents(dst, target); err != nil {
			return err
		}
		switch h.Typeflag {
		case tar.TypeDir:
			if err := os.MkdirAll(target, 0o755); err != nil {
				return err
			}
		case tar.TypeReg, tar.TypeRegA:
			if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
				return err
			}
			mode := os.FileMode(0o644)
			if h.Mode&0o111 != 0 {
				mode = 0o755
			}
			f, err := os.OpenFile(target, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
			if err != nil {
				return fmt.Errorf("untar: %w", err)
			}
			_, werr := io.CopyBuffer(f, io.LimitReader(tr, h.Size), buf)
			cerr := f.Close()
			if werr != nil || cerr != nil {
				return errors.Join(werr, cerr)
			}
			// OpenFile mode bits are narrowed by the process umask, so
			// apply the pack-declared mode explicitly (ADR-012 runs the
			// suite under umask 0077): extraction must be deterministic and
			// keep an executable pack entry executable regardless of umask.
			if err := os.Chmod(target, mode); err != nil {
				return fmt.Errorf("untar: %w", err)
			}
		case tar.TypeSymlink:
			if opt.NoSymlinks {
				return fmt.Errorf("untar: %s: symbolic link refused", h.Name)
			}
			if h.Linkname == "" || path.IsAbs(h.Linkname) || strings.ContainsAny(h.Linkname, "\x00\\") {
				return fmt.Errorf("untar: %s: absolute link target", h.Name)
			}
			resolved := path.Clean(path.Join(path.Dir(name), h.Linkname))
			if resolved == ".." || strings.HasPrefix(resolved, "../") {
				return fmt.Errorf("untar: %s: link leaves the root", h.Name)
			}
			if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
				return err
			}
			if err := os.Symlink(h.Linkname, target); err != nil {
				return fmt.Errorf("untar: %w", err)
			}
			symlinks[name] = h.Linkname
			symlinkOrder = append(symlinkOrder, name)
		case tar.TypeLink:
			if !opt.AllowHardlinks {
				return fmt.Errorf("untar: %s: entry type %q refused", h.Name, h.Typeflag)
			}
			linkClean, err := cleanName(h.Linkname)
			if err != nil || linkClean == "" {
				return fmt.Errorf("untar: %s: invalid hardlink target %q", h.Name, h.Linkname)
			}
			linkTarget := filepath.Join(dst, filepath.FromSlash(linkClean))
			if err := checkParents(dst, linkTarget); err != nil {
				return err
			}
			fi, err := os.Lstat(linkTarget)
			if err != nil || !fi.Mode().IsRegular() {
				return fmt.Errorf("untar: %s: hardlink target %q must be an existing regular file", h.Name, h.Linkname)
			}
			if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
				return err
			}
			if err := os.Link(linkTarget, target); err != nil {
				return fmt.Errorf("untar: %w", err)
			}
		case tar.TypeXGlobalHeader, tar.TypeXHeader:
		default:
			return fmt.Errorf("untar: %s: entry type %q refused", h.Name, h.Typeflag)
		}
	}
}

// maxSymlinkHops caps in-tree symlink chain expansion (as in internal/cas).
const maxSymlinkHops = 40

// validateSymlinkChains expands every extracted symlink target through
// in-tree symlinks component by component, rejecting any chain that walks
// above the extraction root or hops beyond maxSymlinkHops (a loop).
func validateSymlinkChains(symlinks map[string]string, order []string) error {
	for _, name := range order {
		cur := []string{}
		if dir := path.Dir(name); dir != "." {
			cur = strings.Split(dir, "/")
		}
		rem := strings.Split(symlinks[name], "/")
		hops := 0
		for i := 0; i < len(rem); i++ {
			seg := rem[i]
			switch seg {
			case "", ".":
				continue
			case "..":
				if len(cur) == 0 {
					return fmt.Errorf("untar: %s: symlink chain leaves the root", name)
				}
				cur = cur[:len(cur)-1]
			default:
				cand := append(append([]string(nil), cur...), seg)
				key := strings.Join(cand, "/")
				if target, isSym := symlinks[key]; isSym {
					hops++
					if hops > maxSymlinkHops {
						return fmt.Errorf("untar: %s: symlink loop", name)
					}
					if target == "" || path.IsAbs(target) || strings.ContainsAny(target, "\x00\\") {
						return fmt.Errorf("untar: %s: chained symlink %s leaves the root", name, key)
					}
					expanded := strings.Split(target, "/")
					rest := rem[i+1:]
					next := make([]string, 0, len(expanded)+len(rest))
					next = append(next, expanded...)
					next = append(next, rest...)
					rem = next
					i = -1
					continue
				}
				cur = cand
			}
		}
	}
	return nil
}

// checkNotSparse refuses a sparse file: an old GNU one, or one PAX
// records describe (GNU.sparse.*): its logical size is not the bytes it
// carries, and the packs are plain.
func checkNotSparse(h *tar.Header) error {
	if h.Typeflag == tar.TypeGNUSparse {
		return fmt.Errorf("untar: %s: sparse file refused", h.Name)
	}
	for k := range h.PAXRecords {
		if strings.HasPrefix(k, "GNU.sparse.") {
			return fmt.Errorf("untar: %s: sparse file refused (PAX %s)", h.Name, k)
		}
	}
	return nil
}

// cleanName refuses absolute names and any ".." segment.
func cleanName(n string) (string, error) {
	if n == "" || strings.HasPrefix(n, "/") || strings.Contains(n, "\x00") || strings.Contains(n, "\\") {
		return "", fmt.Errorf("untar: name %q refused", n)
	}
	for _, seg := range strings.Split(strings.TrimSuffix(n, "/"), "/") {
		if seg == ".." {
			return "", fmt.Errorf("untar: name %q refused", n)
		}
	}
	c := path.Clean(n)
	if c == "." {
		return "", nil
	}
	return c, nil
}

// checkParents refuses a write through a symlinked parent directory that
// an earlier entry created (a link inside the root may still point at
// another link; nothing is written through one).
func checkParents(root, dir string) error {
	rel, err := filepath.Rel(root, dir)
	if err != nil || rel == "." {
		return nil
	}
	cur := root
	for _, seg := range strings.Split(rel, string(filepath.Separator)) {
		cur = filepath.Join(cur, seg)
		fi, err := os.Lstat(cur)
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		if err != nil {
			return err
		}
		if fi.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("untar: %s: writes through a symbolic link", cur)
		}
	}
	return nil
}
