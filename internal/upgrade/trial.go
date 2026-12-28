// Package upgrade implements the node half of fleet auto-upgrade
// (spawn-node#26, thinkseek/spawn PR #464): a node follows the signed
// release offer carried in a heartbeat Ack, fetches the platform binary
// through the existing signed artifact route, verifies its SHA-256 and
// runs `<new> version`, then performs an atomic file swap next to the
// running binary and lets systemd restart the new image.
//
// Safety is the trial file `spawn-node.trial` beside the binary:
//
//   - a pending record {"seq","to","starts"} counts process starts after
//     `spawn-node run` has parsed its flags and acquired the identity lock;
//     the 4th start rolls back (crash_loop);
//   - a trial build that gets no signed beat within NoBeatTimeout rolls
//     back (no_beat);
//   - a non-zero exit before the first signed beat rolls back too, while
//     the RestartPrevent exit codes 76/78 are preserved;
//   - the first signed 200 of a trial build deletes the trial (good end);
//   - a rolled-back record {"seq","rolled_back","reason"} is kept and
//     reported on every beat so the control plane's per-seq circuit
//     breaker and this node's own offer filter never retry that or any
//     older seq;
//   - a pending trial naming a build other than the running one is a hand
//     install and wins (the trial is deleted).
//
// The package is pure standard library plus proto wire types; all external
// effects (download, version execution, exit/drain hooks) are injectable so
// the state machine is fully testable with temp directories.
package upgrade

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/thinkseek/spawn-node/proto"
)

// File names live in the directory systemd starts the binary from (the
// directory of os.Executable unless Config.BinDir overrides it).
const (
	TrialFile    = "spawn-node.trial"
	BinFile      = "spawn-node"
	PrevFile     = "spawn-node.prev"
	PrevTmpFile  = ".spawn-node.prev.tmp"
	NewFile      = ".spawn-node.new"
	TrialTmpGlob = ".spawn-node-trial-*"
	NewTmpPrefix = ".spawn-node.new.tmp-"
)

// MaxStarts is the start count at which a pending trial is rolled back as
// crash_loop: the new image gets starts 1..3 to beat; the 4th invocation
// performs the rollback.
const MaxStarts = 4

// DefaultNoBeatTimeout is the design's 120 s window without a signed 200.
const DefaultNoBeatTimeout = 120 * time.Second

// DefaultVersionTimeout bounds the `.spawn-node.new version` probe.
const DefaultVersionTimeout = 10 * time.Second

// Record is the exact JSON content of spawn-node.trial. Two shapes share
// one struct: a pending trial uses Seq/To/Starts; a rolled-back marker uses
// Seq/RolledBack/Reason.
type Record struct {
	Seq        int64  `json:"seq"`
	To         string `json:"to,omitempty"`
	Starts     int    `json:"starts,omitempty"`
	RolledBack string `json:"rolled_back,omitempty"`
	Reason     string `json:"reason,omitempty"`
}

// Layout names the upgrade files in one binary directory.
type Layout struct{ Dir string }

func (l Layout) Trial() string   { return filepath.Join(l.Dir, TrialFile) }
func (l Layout) Bin() string     { return filepath.Join(l.Dir, BinFile) }
func (l Layout) Prev() string    { return filepath.Join(l.Dir, PrevFile) }
func (l Layout) PrevTmp() string { return filepath.Join(l.Dir, PrevTmpFile) }
func (l Layout) New() string     { return filepath.Join(l.Dir, NewFile) }

// ReadRecord reads and parses the trial file. A missing file returns
// os.ErrNotExist (wrapped); a JSON null/empty object is reported as
// ErrInvalidTrial.
func ReadRecord(path string) (*Record, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var r Record
	if err := json.Unmarshal(data, &r); err != nil {
		return nil, fmt.Errorf("parse %s: %w", path, err)
	}
	if r.Seq < 1 || (r.To == "" && r.RolledBack == "") {
		return nil, fmt.Errorf("%s: not a trial or rolled-back record", path)
	}
	if r.RolledBack != "" && !proto.ValidUpgradeReason(r.Reason) {
		return nil, fmt.Errorf("%s: rolled-back record has invalid reason %q", path, r.Reason)
	}
	return &r, nil
}

// WriteRecordAtomic writes the trial record via a same-directory temp file,
// fsyncs it, renames it into place and fsyncs the directory, so a crash
// never leaves a half-written trial. The file is mode 0600 (it names builds
// and sequences only, but lives next to the binary).
func WriteRecordAtomic(path string, r *Record) error {
	data, err := json.Marshal(r)
	if err != nil {
		return err
	}
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, TrialTmpGlob)
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		return err
	}
	cleanup = false
	return SyncDir(dir)
}

// SyncDir fsyncs a directory so renames and links are durable.
func SyncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

// VerifyFileSHA256 hashes path and requires it to equal the digest's
// sha256:<64 lowercase hex> value.
func VerifyFileSHA256(path, digest string) error {
	want, ok := strings.CutPrefix(digest, proto.AssetDigestPrefix)
	if !ok || len(want) != 64 {
		return fmt.Errorf("digest %q is not sha256:<64 hex>", digest)
	}
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return err
	}
	got := hex.EncodeToString(h.Sum(nil))
	if got != want {
		return fmt.Errorf("sha256 mismatch: got %s want %s", got, want)
	}
	return nil
}

// StageBinary copies the verified blob at blobPath into the binary
// directory as `.spawn-node.new` (mode 0755, fsync, atomic rename + dir
// fsync) and returns the staged path.
func StageBinary(blobPath, binDir string) (string, error) {
	src, err := os.Open(blobPath)
	if err != nil {
		return "", err
	}
	defer src.Close()
	tmp, err := os.CreateTemp(binDir, NewTmpPrefix+"*")
	if err != nil {
		return "", err
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()
	if _, err := io.Copy(tmp, src); err != nil {
		_ = tmp.Close()
		return "", err
	}
	if err := tmp.Chmod(0o755); err != nil {
		_ = tmp.Close()
		return "", err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return "", err
	}
	if err := tmp.Close(); err != nil {
		return "", err
	}
	final := filepath.Join(binDir, NewFile)
	if err := os.Rename(tmpName, final); err != nil {
		return "", err
	}
	cleanup = false
	if err := SyncDir(binDir); err != nil {
		return "", err
	}
	return final, nil
}

// syncDirFn is the directory fsync Swap uses; tests may replace it to
// inject a failure after the rename commit point.
var syncDirFn = SyncDir

// Swap installs a verified, version-checked new binary: write the pending
// trial first, hard-link the running binary to `.spawn-node.prev` (via a
// temp name renamed over spawn-node.prev), rename `.spawn-node.new` over
// spawn-node, then fsync the directory. `spawn-node` exists at every
// instant and the running old inode stays alive via spawn-node.prev.
//
// The rename over spawn-node is the commit point. Once it succeeds the
// new binary is installed even if the directory fsync reports an error;
// that error is logged and the swap still returns nil so the caller never
// records RolledBack while the new image is actually in place.
func Swap(l Layout, rec *Record, logf ...func(string, ...any)) error {
	var log func(string, ...any)
	if len(logf) > 0 {
		log = logf[0]
	}
	if err := WriteRecordAtomic(l.Trial(), rec); err != nil {
		return fmt.Errorf("write trial: %w", err)
	}
	// A stale prev-temp from an interrupted earlier swap is our own name.
	if err := os.Remove(l.PrevTmp()); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("remove stale %s: %w", PrevTmpFile, err)
	}
	if err := os.Link(l.Bin(), l.PrevTmp()); err != nil {
		return fmt.Errorf("hard-link current binary to %s: %w", PrevTmpFile, err)
	}
	if err := os.Rename(l.PrevTmp(), l.Prev()); err != nil {
		return fmt.Errorf("replace %s: %w", PrevFile, err)
	}
	if err := os.Rename(l.New(), l.Bin()); err != nil {
		return fmt.Errorf("install new binary over %s: %w", BinFile, err)
	}
	// Commit point reached: the new binary is installed. A directory fsync
	// failure here weakens crash durability, not the installed state.
	if err := syncDirFn(l.Dir); err != nil && log != nil {
		log("fsync binary directory after installing %s: %v", BinFile, err)
	}
	return nil
}

// Rollback restores spawn-node.prev over spawn-node and writes the
// rolled-back trial marker. It is one rename plus one file write: it
// fetches nothing and runs nothing new.
func Rollback(l Layout, rec *Record, reason string) (*Record, error) {
	if rec == nil || rec.To == "" {
		return nil, errors.New("rollback: pending trial record required")
	}
	if err := os.Rename(l.Prev(), l.Bin()); err != nil {
		return nil, fmt.Errorf("restore %s over %s: %w", PrevFile, BinFile, err)
	}
	rb := &Record{Seq: rec.Seq, RolledBack: rec.To, Reason: reason}
	if err := WriteRecordAtomic(l.Trial(), rb); err != nil {
		return nil, fmt.Errorf("write rolled-back trial: %w", err)
	}
	if err := SyncDir(l.Dir); err != nil {
		return nil, fmt.Errorf("fsync binary directory: %w", err)
	}
	return rb, nil
}

// AutoEnabled resolves the node-side follow switch. The kill switch is
// SPAWN_NODE_AUTO_UPGRADE=off (also 0/false/no/disabled); an explicit
// on/1/true/yes/enabled forces it on even outside systemd (tests and
// manual runs). With no override, following is enabled only under systemd
// ($INVOCATION_ID set), because the swap relies on Restart=always to boot
// the new image.
func AutoEnabled(getenv func(string) string, invocationID string) bool {
	switch strings.ToLower(strings.TrimSpace(getenv("SPAWN_NODE_AUTO_UPGRADE"))) {
	case "off", "0", "false", "no", "disabled":
		return false
	case "on", "1", "true", "yes", "enabled":
		return true
	}
	return strings.TrimSpace(invocationID) != ""
}

// PlatformKey returns the canonical GOOS/GOARCH asset key the control
// plane derives from the enrolled spec labels (linux/amd64, linux/arm64).
func PlatformKey(goos, goarch string) string {
	return goos + "/" + goarch
}
