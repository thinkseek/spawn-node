//go:build !unix

package nodegc

import "io/fs"

// owner cannot tell here: no entry is the daemon's.
func owner(fs.FileInfo) (int, bool) { return 0, false }

// fileID cannot tell here: no tree can be inspected.
func fileID(fs.FileInfo) (FileID, bool) { return FileID{}, false }
