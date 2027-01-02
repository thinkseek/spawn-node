package result

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/thinkseek/spawn-node/internal/safedir"
)

// LogInfo describes a built log.
type LogInfo struct {
	Bytes       int64  // log_bytes
	SHA256      string // log_sha256
	StdoutBytes int64  // the stdout part of the log, marker included
	Truncated   bool
}

// Plan is how much of each stream a log keeps.
type Plan struct {
	Stdout, Stderr StreamPlan
}

// StreamPlan: the whole stream, or its first Head bytes, a marker line
// naming Omitted bytes, and its last Tail bytes.
type StreamPlan struct {
	Total   int64
	Cut     bool
	Head    int64
	Tail    int64
	Omitted int64
}

// Marker is the line between the kept head and tail of a cut stream.
func Marker(omitted int64) string {
	return fmt.Sprintf("| spawn-node: %d bytes omitted\n", omitted)
}

// Size is the stream's size in the log.
func (p StreamPlan) Size() int64 {
	if !p.Cut {
		return p.Total
	}
	return p.Head + int64(len(Marker(p.Omitted))) + p.Tail
}

// PlanLog applies the truncation rule. When stdout + stderr fit in LogCap
// both are kept whole. Otherwise each stream has a budget: a stream no
// larger than half the cap (less a marker's room) is kept whole and the
// other gets the rest; when both are larger each gets half. A stream over
// its budget keeps its first HeadKeep bytes, one marker line, and its last
// budget − HeadKeep − 64 bytes (the gate's facts are at the end of stdout).
// The log is then never over LogCap.
func PlanLog(stdout, stderr int64, lim Limits) Plan {
	p := Plan{StreamPlan{Total: stdout}, StreamPlan{Total: stderr}}
	if stdout+stderr <= lim.LogCap {
		return p
	}
	half := lim.LogCap/2 - markerReserve
	var bOut, bErr int64
	switch {
	case stdout <= half:
		bOut, bErr = stdout, lim.LogCap-stdout-markerReserve
	case stderr <= half:
		bOut, bErr = lim.LogCap-stderr-markerReserve, stderr
	default:
		bOut, bErr = half, half
	}
	cut := func(total, budget int64) StreamPlan {
		if total <= budget {
			return StreamPlan{Total: total}
		}
		tail := budget - lim.HeadKeep - markerReserve
		return StreamPlan{Total: total, Cut: true, Head: lim.HeadKeep, Tail: tail, Omitted: total - lim.HeadKeep - tail}
	}
	return Plan{cut(stdout, bOut), cut(stderr, bErr)}
}

// BuildLog writes <dir>/log from the two captures in one streaming pass,
// hashing as it copies, and removes the capture files.
func BuildLog(dir string, stdout, stderr *Capture, lim Limits) (LogInfo, error) {
	plan := PlanLog(stdout.Total(), stderr.Total(), lim)
	f, err := os.CreateTemp(dir, ".log-*.part")
	if err != nil {
		return LogInfo{}, err
	}
	tmp := f.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmp)
		}
	}()
	if err := f.Chmod(0o600); err != nil {
		_ = f.Close()
		return LogInfo{}, err
	}
	h := sha256.New()
	cw := &countWriter{w: io.MultiWriter(f, h)}
	buf := make([]byte, 64<<10)
	write := func(c *Capture, sp StreamPlan) error {
		if !sp.Cut {
			return c.copySpan(cw, 0, sp.Total, buf)
		}
		if err := c.copySpan(cw, 0, sp.Head, buf); err != nil {
			return err
		}
		if _, err := io.WriteString(cw, Marker(sp.Omitted)); err != nil {
			return err
		}
		return c.copySpan(cw, sp.Total-sp.Tail, sp.Total, buf)
	}
	err = write(stdout, plan.Stdout)
	outBytes := cw.n
	if err == nil {
		err = write(stderr, plan.Stderr)
	}
	if err == nil {
		err = f.Sync()
	}
	cerr := f.Close()
	if err != nil || cerr != nil {
		return LogInfo{}, errors.Join(err, cerr)
	}
	if cw.n > lim.LogCap {
		return LogInfo{}, fmt.Errorf("result: log of %d bytes over the cap", cw.n)
	}
	if err := os.Rename(tmp, filepath.Join(dir, "log")); err != nil {
		return LogInfo{}, err
	}
	cleanup = false
	stdout.Close()
	stderr.Close()
	stdout.Remove()
	stderr.Remove()
	if err := safedir.SyncDir(dir); err != nil {
		return LogInfo{}, err
	}
	return LogInfo{Bytes: cw.n, SHA256: hex.EncodeToString(h.Sum(nil)), StdoutBytes: outBytes,
		Truncated: plan.Stdout.Cut || plan.Stderr.Cut}, nil
}

// WriteEmptyLog writes an empty log (a job that never ran).
func WriteEmptyLog(dir string) (LogInfo, error) {
	if err := os.WriteFile(filepath.Join(dir, "log"), nil, 0o600); err != nil {
		return LogInfo{}, err
	}
	s := sha256.Sum256(nil)
	return LogInfo{SHA256: hex.EncodeToString(s[:])}, nil
}

type countWriter struct {
	w io.Writer
	n int64
}

func (c *countWriter) Write(p []byte) (int, error) {
	n, err := c.w.Write(p)
	c.n += int64(n)
	return n, err
}
