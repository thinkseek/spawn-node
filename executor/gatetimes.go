package executor

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"

	"github.com/thinkseek/spawn-node/sandbox"
)

// Gate timing persistence. A gate reads the node's GateTimesDir read-only
// (gate-times-ro, SPAWN_GATE_TIMES_READ_DIR) and writes what it learns in its
// own slot; once the gate is accepted the node copies validated facts out
// of the slot. Candidate code never writes GateTimesDir, and a gate that was
// not accepted leaves nothing in it. Only a directory-backed slot (L1) still
// holds them then: an L0 slot is a tmpfs in the gate's own mount namespace.
var (
	gateTimeRoot  = regexp.MustCompile(`^[0-9a-f]{40}$`)
	gateTimeName  = regexp.MustCompile(`^(candidate|base)\.[A-Za-z0-9._-]+\.sh$`)
	gateTimeValue = regexp.MustCompile(`^[1-9][0-9]{0,7}$`)
	gateTimeCost  = regexp.MustCompile(`^([A-Za-z0-9._-]+)\t(lib|bin|test|doc)\t([A-Za-z0-9._-]+)\t([1-9][0-9]{0,8})$`)
)

const (
	gateTimeMaxMS    = 86400000 // a scenario time, whole milliseconds
	gateTimeMaxBytes = 32
	gateWeightsName  = "check-tests-weights.tsv"
	gateWeightsBytes = 64 << 10
	gateWeightsKeys  = 512
	gateTimeMaxRoots = 16
)

// harvestMu holds harvestGateTimes's read-merge-write of a weights file
// against other accepted gates finishing at once.
var harvestMu sync.Mutex

// setCheckTestsShards defaults SPAWN_CHECK_TESTS_SHARDS (check-tests.sh: 2)
// from the gate's build jobs (24 jobs: 6, 10: 3, 8 or fewer: 2); a grant
// that names it decides.
func setCheckTestsShards(envm, grant map[string]string) {
	if _, set := grant["SPAWN_CHECK_TESTS_SHARDS"]; set {
		return
	}
	jobs, _ := strconv.Atoi(envm["SPAWN_GATE_JOBS"])
	envm["SPAWN_CHECK_TESTS_SHARDS"] = strconv.Itoa(min(max((max(jobs, 1)+2)/4, 2), 6))
}

// gateAccepted reports a gate that ran to exit 0, was not killed by the node
// and wrote the verdict accepted (v1).
func gateAccepted(o *sandbox.Outcome) bool {
	if !o.Started || o.Signal != nil || o.ExitCode == nil || *o.ExitCode != 0 {
		return false
	}
	var v struct {
		V       int    `json:"v"`
		Verdict string `json:"verdict"`
	}
	return json.Unmarshal(o.Verdict, &v) == nil && v.V == 1 && v.Verdict == "accepted"
}

// gateTimesRead is GateTimesDir, made now, to bind read-only into a gate
// ("": none, or not made; the gate runs without it).
func (e *Executor) gateTimesRead() string {
	d := e.cfg.GateTimesDir
	if d == "" {
		return ""
	}
	if err := os.MkdirAll(d, 0o755); err != nil {
		e.cfg.Logf("gate times: %s: %v", d, err)
		return ""
	}
	return d
}

// plain reports p as a directory or file that is not a symlink.
func plain(p string, dir bool) bool {
	fi, err := os.Lstat(p)
	return err == nil && fi.Mode()&os.ModeSymlink == 0 && fi.IsDir() == dir
}

// readPlain reads p, a regular file that is not a symlink, of at most max
// bytes; ok is false when it is anything else.
func readPlain(p string, max int64) (b []byte, ok bool) {
	fi, err := os.Lstat(p)
	if err != nil || !fi.Mode().IsRegular() || fi.Size() > max {
		return nil, false
	}
	b, err = os.ReadFile(p)
	return b, err == nil && int64(len(b)) <= max
}

// writeAtomic writes b to dst (its directory made) through a temporary file
// renamed over it.
func writeAtomic(dst string, b []byte) (err error) {
	if err = os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(dst), ".gate-times-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if _, err = f.Write(b); err == nil {
		err = f.Chmod(0o644)
	}
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	return os.Rename(f.Name(), dst)
}

// scenarioMS is a scenario time file's whole milliseconds (1 to
// gateTimeMaxMS), or "" when it is not one.
func scenarioMS(b []byte) string {
	s := strings.TrimSpace(string(b))
	n, err := strconv.Atoi(s)
	if !gateTimeValue.MatchString(s) || err != nil || n > gateTimeMaxMS {
		return ""
	}
	return s
}

// parseWeights is a check-tests-weights.tsv's pkg, kind and name (its key)
// by weight (a later line of a key wins); nil when a line is malformed or
// there are more than gateWeightsKeys.
func parseWeights(b []byte) map[string]string {
	out, lines := map[string]string{}, 0
	for _, line := range strings.Split(string(b), "\n") {
		if line == "" {
			continue
		}
		m := gateTimeCost.FindStringSubmatch(line)
		if m == nil {
			return nil
		}
		if lines++; lines > gateWeightsKeys {
			return nil
		}
		out[m[1]+"\t"+m[2]+"\t"+m[3]] = m[4]
	}
	return out
}

// harvestGateTimes copies what an accepted gate left in srcRoot (its
// <home>/.cache/spawn/gate-times) into dstRoot (the node's GateTimesDir):
// up to gateTimeMaxRoots <repository root commit> directories, each its
// candidate|base.<scenario>.sh times and its check-tests-weights.tsv merged
// over the one kept (the new file's keys win; at most gateWeightsKeys keys,
// the new file's first). Best effort: a symlink, a malformed entry or an
// oversized file is skipped; an error is one that stopped the copy.
func harvestGateTimes(srcRoot, dstRoot string) error {
	// The gate wrote this path: none of it may lead elsewhere on the host.
	cache := filepath.Dir(filepath.Dir(srcRoot))
	if !plain(cache, true) || !plain(filepath.Join(cache, "spawn"), true) || !plain(srcRoot, true) {
		return nil
	}
	ents, err := os.ReadDir(srcRoot)
	if err != nil {
		return err
	}
	harvestMu.Lock()
	defer harvestMu.Unlock()
	roots := 0
	for _, ent := range ents {
		if !gateTimeRoot.MatchString(ent.Name()) || !plain(filepath.Join(srcRoot, ent.Name()), true) {
			continue
		}
		if roots++; roots > gateTimeMaxRoots {
			break
		}
		if err := harvestRoot(filepath.Join(srcRoot, ent.Name()), filepath.Join(dstRoot, ent.Name())); err != nil {
			return err
		}
	}
	return nil
}

func harvestRoot(src, dst string) error {
	ents, err := os.ReadDir(src)
	if err != nil {
		return err
	}
	var fresh map[string]string // nil until a valid weights file is read
	for _, ent := range ents {
		p, name := filepath.Join(src, ent.Name()), ent.Name()
		switch {
		case gateTimeName.MatchString(name):
			if b, ok := readPlain(p, gateTimeMaxBytes); ok {
				if ms := scenarioMS(b); ms != "" {
					if err := writeAtomic(filepath.Join(dst, name), []byte(ms)); err != nil {
						return err
					}
				}
			}
		case name == gateWeightsName:
			if b, ok := readPlain(p, gateWeightsBytes); ok {
				fresh = parseWeights(b)
			}
		}
	}
	if fresh == nil {
		return nil
	}
	merged := map[string]string{}
	if b, ok := readPlain(filepath.Join(dst, gateWeightsName), gateWeightsBytes); ok {
		merged = parseWeights(b)
	}
	for k, v := range fresh {
		merged[k] = v
	}
	// Over the cap the keys this run measured are kept; the rest go in key order.
	keys := append(sortedKeys(fresh), slices.DeleteFunc(sortedKeys(merged), func(k string) bool { _, ok := fresh[k]; return ok })...)
	if len(keys) > gateWeightsKeys {
		keys = keys[:gateWeightsKeys]
	}
	slices.Sort(keys)
	var out bytes.Buffer
	for _, k := range keys {
		out.WriteString(k + "\t" + merged[k] + "\n")
	}
	return writeAtomic(filepath.Join(dst, gateWeightsName), out.Bytes())
}
