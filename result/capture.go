// Package result turns a finished job into what POST
// /node/v1/jobs/<job_id>/result carries (section 3.5): one line of metadata
// JSON, one '\n', then the log (stdout then stderr), at most 32 MiB, built
// in a streaming pass that hashes as it copies. Nothing larger than a
// 64 KiB buffer is ever held in memory, and the disk a stream may use is
// bounded while the job runs: each stream keeps its head in one file and a
// ring of its tail in another.
package result

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"sync"
)

// Limits of a result.
type Limits struct {
	LogCap   int64 // the whole log (32 MiB)
	HeadKeep int64 // what a truncated stream keeps of its start (4 MiB)
}

// DefaultLimits are section 3.5's numbers.
var DefaultLimits = Limits{LogCap: 32 << 20, HeadKeep: 4 << 20}

// markerReserve is the room kept for one marker line
// "| spawn-node: <n> bytes omitted\n" (at most 49 bytes).
const markerReserve = 64

// ringSize is the most of a stream's tail a log can ever keep.
func (l Limits) ringSize() int64 { return l.LogCap - l.HeadKeep }

// Capture is one output stream of a running job, written to
// <dir>/<name>.head (its first HeadKeep bytes) and <dir>/<name>.tail (a
// ring of everything after them, at most LogCap − HeadKeep bytes).
type Capture struct {
	lim  Limits
	head *os.File
	tail *os.File

	mu    sync.Mutex
	total int64
	err   error
}

// NewCapture creates the two files of stream name in dir.
func NewCapture(dir, name string, lim Limits) (*Capture, error) {
	h, err := os.OpenFile(filepath.Join(dir, name+".head"), os.O_RDWR|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return nil, err
	}
	t, err := os.OpenFile(filepath.Join(dir, name+".tail"), os.O_RDWR|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		h.Close()
		return nil, err
	}
	return &Capture{lim: lim, head: h, tail: t}, nil
}

// Write never fails toward the job (a full disk loses output, not the
// gate); the first error is kept for Err.
func (c *Capture) Write(p []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	n := len(p)
	for len(p) > 0 && c.err == nil {
		if c.total < c.lim.HeadKeep {
			k := min(int64(len(p)), c.lim.HeadKeep-c.total)
			if _, err := c.head.WriteAt(p[:k], c.total); err != nil {
				c.err = err
			}
			c.total += k
			p = p[k:]
			continue
		}
		ring := c.lim.ringSize()
		off := (c.total - c.lim.HeadKeep) % ring
		k := min(int64(len(p)), ring-off)
		if _, err := c.tail.WriteAt(p[:k], off); err != nil {
			c.err = err
		}
		c.total += k
		p = p[k:]
	}
	return n, nil
}

// Total is how many bytes the stream produced.
func (c *Capture) Total() int64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.total
}

// Err is the first write error.
func (c *Capture) Err() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.err
}

// Close closes both files.
func (c *Capture) Close() error {
	return errors.Join(c.head.Close(), c.tail.Close())
}

// Remove deletes the two files (after the log is built).
func (c *Capture) Remove() {
	os.Remove(c.head.Name())
	os.Remove(c.tail.Name())
}

// span reads [from, to) of the stream's bytes, which must be retained:
// within the head, or within the last ringSize bytes.
func (c *Capture) copySpan(w io.Writer, from, to int64, buf []byte) error {
	for from < to {
		if from < c.lim.HeadKeep {
			k := min(to, c.lim.HeadKeep) - from
			if err := copyAt(w, c.head, from, k, buf); err != nil {
				return err
			}
			from += k
			continue
		}
		if c.total-from > c.lim.ringSize() {
			return errors.New("result: span no longer in the ring")
		}
		ring := c.lim.ringSize()
		off := (from - c.lim.HeadKeep) % ring
		k := min(to-from, ring-off)
		if err := copyAt(w, c.tail, off, k, buf); err != nil {
			return err
		}
		from += k
	}
	return nil
}

func copyAt(w io.Writer, f *os.File, off, n int64, buf []byte) error {
	_, err := io.CopyBuffer(w, io.NewSectionReader(f, off, n), buf)
	return err
}
