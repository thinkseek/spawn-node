// Package untar extracts the deterministic ustar packs the primary makes
// (controller packs, registry packs, context packs) without trusting
// their paths: no absolute name, no ".." segment, no link that leaves the
// root, no device, FIFO or sparse file, and a cap on the total size.
package untar

import (
	"archive/tar"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"strings"
)

// Options bound one extraction.
type Options struct {
	MaxBytes int64 // total regular-file bytes (0: 4 GiB)
	MaxFiles int   // entries (0: 1 000 000)
	// NoSymlinks refuses every symbolic link, even one inside the root
	// (hard links, devices and FIFOs are always refused).
	NoSymlinks bool
}

// Extract writes the tar stream r under dst, which must exist and be empty
// or hold only directories the stream also names.
func Extract(r io.Reader, dst string, opt Options) error {
	if opt.MaxBytes == 0 {
		opt.MaxBytes = 4 << 30
	}
	if opt.MaxFiles == 0 {
		opt.MaxFiles = 1_000_000
	}
	tr := tar.NewReader(r)
	var total int64
	buf := make([]byte, 64<<10)
	for n := 0; ; n++ {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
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
		if name == "" {
			continue // "./"
		}
		target := filepath.Join(dst, filepath.FromSlash(name))
		if err := checkParents(dst, filepath.Dir(target)); err != nil {
			return err
		}
		switch h.Typeflag {
		case tar.TypeDir:
			if err := os.MkdirAll(target, 0o755); err != nil {
				return err
			}
		case tar.TypeReg, tar.TypeRegA:
			// Compared before adding: total+h.Size may overflow.
			if h.Size < 0 || h.Size > opt.MaxBytes-total {
				return errors.New("untar: over the size cap")
			}
			total += h.Size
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
			if path.IsAbs(h.Linkname) {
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
		case tar.TypeXGlobalHeader:
		default:
			return fmt.Errorf("untar: %s: entry type %q refused", h.Name, h.Typeflag)
		}
	}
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
