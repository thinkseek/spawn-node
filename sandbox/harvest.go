package sandbox

import (
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
)

// What ReadHarvestDir reads: at most MaxHarvestRoots subdirectories named as
// a repository root commit, MaxHarvestFiles regular files of at most
// MaxHarvestFile bytes each, MaxHarvestBytes in all. Each directory listing
// is read in bounded batches and at most maxHarvestDirEntries entries, so a
// hostile gate directory is never read whole.
const (
	MaxHarvestRoots = 16
	MaxHarvestFiles = 64
	MaxHarvestFile  = 64 << 10
	MaxHarvestBytes = 96 << 10

	maxHarvestDirEntries = 256
	maxHarvestReadBatch  = 32
)

var harvestRootName = regexp.MustCompile(`^[0-9a-f]{40}$`)

// ReadHarvestDir is what a gate left in root (the plan's HarvestDir): the
// regular files directly in its <40 lowercase hex> subdirectories, each as
// "<subdirectory>/<file>". A symlink is never followed, at any level, and
// nothing but a regular file is read (a fifo does not block): such an entry
// is skipped. Nil when nothing was read.
func ReadHarvestDir(root string) map[string][]byte {
	dir, ok := openDirPath(root)
	if !ok {
		return nil
	}
	defer dir.Close()
	ents, err := readSorted(dir, maxHarvestDirEntries)
	if err != nil {
		return nil
	}
	var files map[string][]byte
	count, size, roots := 0, 0, 0
	for _, ent := range ents {
		if !harvestRootName.MatchString(ent.Name()) {
			continue
		}
		if roots++; roots > MaxHarvestRoots {
			break
		}
		count, size, files = readHarvestRoot(dir, ent.Name(), count, size, files)
	}
	return files
}

// readHarvestRoot reads one repository root's files into files and reports
// the file count and byte count then.
func readHarvestRoot(dir *os.File, root string, count, size int, files map[string][]byte) (int, int, map[string][]byte) {
	sub, err := openNoFollow(dir, root, true)
	if err != nil {
		return count, size, files
	}
	defer sub.Close()
	ents, err := readSorted(sub, maxHarvestDirEntries)
	if err != nil {
		return count, size, files
	}
	for _, ent := range ents {
		if count >= MaxHarvestFiles || size >= MaxHarvestBytes {
			break
		}
		max := min(MaxHarvestFile, MaxHarvestBytes-size)
		b, ok := readNoFollow(sub, ent.Name(), max)
		if !ok {
			continue
		}
		if files == nil {
			files = map[string][]byte{}
		}
		files[root+"/"+ent.Name()] = b
		count, size = count+1, size+len(b)
	}
	return count, size, files
}

// readSorted reads at most limit entries from dir in batches and sorts them
// by name (a File's own ReadDir does not sort), so the caps below always fall
// on the same entries among those read.
func readSorted(dir *os.File, limit int) ([]os.DirEntry, error) {
	ents := make([]os.DirEntry, 0, min(limit, maxHarvestReadBatch))
	for len(ents) < limit {
		batch, err := dir.ReadDir(min(maxHarvestReadBatch, limit-len(ents)))
		ents = append(ents, batch...)
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, err
		}
		if len(batch) == 0 {
			break
		}
	}
	slices.SortFunc(ents, func(a, b os.DirEntry) int { return strings.Compare(a.Name(), b.Name()) })
	return ents, nil
}

// openDirPath opens the absolute path as a directory, each of its components
// in turn and none of them a symlink.
func openDirPath(path string) (*os.File, bool) {
	dir, err := os.Open("/")
	if err != nil {
		return nil, false
	}
	for _, c := range strings.Split(filepath.Clean(path), string(filepath.Separator)) {
		if c == "" {
			continue
		}
		next, err := openNoFollow(dir, c, true)
		dir.Close()
		if err != nil {
			return nil, false
		}
		dir = next
	}
	return dir, true
}

// readNoFollow reads name inside dir, a regular file that is not a symlink
// of at most max bytes; ok is false when it is anything else.
func readNoFollow(dir *os.File, name string, max int) (b []byte, ok bool) {
	f, err := openNoFollow(dir, name, false)
	if err != nil {
		return nil, false
	}
	defer f.Close()
	if fi, err := f.Stat(); err != nil || !fi.Mode().IsRegular() || fi.Size() > int64(max) {
		return nil, false
	}
	b, err = io.ReadAll(io.LimitReader(f, int64(max)+1))
	return b, err == nil && len(b) <= max
}
