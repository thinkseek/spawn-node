package proto

import (
	"crypto/sha256"
	"encoding/hex"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
)

// TreeSHA256V1 is integrate/inputs.rs::scenarios_sha256, named so the node
// shares it (section 7): every regular file under root (symbolic links are
// neither followed nor hashed; other non-regular files are skipped), path
// relative to root, sorted bytewise; the digest is SHA-256 over the lines
// "<hex SHA-256 of the file>  <path>\n". With registry set, files named
// .package-cache or .package-cache-mutate are skipped.
func TreeSHA256V1(root string, registry bool) (string, error) {
	type file struct{ rel, abs string }
	var files []file
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if p == root {
			return nil
		}
		if !d.Type().IsRegular() {
			return nil // directories are walked; symlinks and devices are skipped
		}
		if registry && (d.Name() == ".package-cache" || d.Name() == ".package-cache-mutate") {
			return nil
		}
		rel, err := filepath.Rel(root, p)
		if err != nil {
			return err
		}
		files = append(files, file{filepath.ToSlash(rel), p})
		return nil
	})
	if err != nil {
		return "", err
	}
	sort.Slice(files, func(i, j int) bool { return files[i].rel < files[j].rel }) // Go strings compare bytewise
	all := sha256.New()
	for _, f := range files {
		sum, err := fileSHA256(f.abs)
		if err != nil {
			return "", err
		}
		io.WriteString(all, sum+"  "+f.rel+"\n")
	}
	return hex.EncodeToString(all.Sum(nil)), nil
}

func fileSHA256(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}
