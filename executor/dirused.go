package executor

import (
	"io/fs"
	"math"
	"os"
	"path/filepath"

	"github.com/thinkseek/spawn-node/proto"
)

const (
	// maxDirUsedEntries and maxDirUsedDepth bound the L1 slot walk so a
	// hostile gate tree cannot stall an executor slot goroutine indefinitely.
	maxDirUsedEntries = 4096
	maxDirUsedDepth   = 32
	dirUsedReadBatch  = 64
)

// dirUsedMB returns the total regular-file bytes inside root rounded up to MiB
// (clamped to proto.MaxTmpfsBudgetMB) so L1 (scratch_mb) spills report real
// workspace peak usage for single-step adaptive L0 sizing. The walk is bounded
// in entries and depth, and each directory is read in batches.
func dirUsedMB(root string) int64 {
	var total int64
	entries := 0
	var walk func(path string, depth int)
	walk = func(path string, depth int) {
		f, err := os.Open(path)
		if err != nil {
			return
		}
		defer f.Close()
		for entries < maxDirUsedEntries {
			batch, err := f.ReadDir(min(dirUsedReadBatch, maxDirUsedEntries-entries))
			for _, d := range batch {
				if entries >= maxDirUsedEntries || total == math.MaxInt64 {
					return
				}
				entries++
				if d.Type()&fs.ModeSymlink != 0 {
					continue
				}
				if d.IsDir() {
					if depth < maxDirUsedDepth {
						walk(filepath.Join(path, d.Name()), depth+1)
					}
					continue
				}
				info, ierr := d.Info()
				if ierr != nil || !info.Mode().IsRegular() || info.Size() <= 0 {
					continue
				}
				if info.Size() > math.MaxInt64-total {
					total = math.MaxInt64
					return
				}
				total += info.Size()
			}
			if err != nil || len(batch) == 0 {
				return
			}
		}
	}
	walk(root, 0)
	if total <= 0 {
		return 0
	}
	const mib = int64(1) << 20
	if total > math.MaxInt64-(mib-1) {
		return proto.MaxTmpfsBudgetMB
	}
	return min((total+mib-1)>>20, proto.MaxTmpfsBudgetMB)
}
