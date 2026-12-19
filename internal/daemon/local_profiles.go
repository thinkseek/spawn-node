package daemon

import (
	"context"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/thinkseek/spawn-node/proto"
)

const localProfileProbeTimeout = 5 * time.Second

// AgyLoginProbe checks whether `agy` is legitimately signed in for homeDir.
// Implementations must never read or log raw credential/token bytes.
type AgyLoginProbe func(ctx context.Context, homeDir string) bool

// DefaultAgyLoginProbe runs official `HOME=<homeDir> <agyBin> login --status`.
func DefaultAgyLoginProbe(agyBin string) AgyLoginProbe {
	bin := strings.TrimSpace(agyBin)
	if bin == "" {
		bin = "agy"
	}
	return func(ctx context.Context, homeDir string) bool {
		pctx, cancel := context.WithTimeout(ctx, localProfileProbeTimeout)
		defer cancel()
		cmd := exec.CommandContext(pctx, bin, "login", "--status")
		cmd.Env = []string{
			"HOME=" + homeDir,
			"PATH=" + os.Getenv("PATH"),
		}
		return cmd.Run() == nil
	}
}

// DiscoverLocalAgyHomes scans strictly local isolated already-signed-in AGY
// subscription homes on this machine:
//  1. userHome/.t3/userdata/providers/antigravity/*/usage-home -> "agy:t3-<short8>"
//  2. userHome/.spawn-node/agy-homes/* -> "agy:<dirname>"
//
// Raw userHome is intentionally excluded so a jailed bwrap worker is never
// exposed to operator-wide ~/.ssh or ~/.config credentials. Only directories
// passing `probe` (official `agy login --status`) are returned.
func DiscoverLocalAgyHomes(ctx context.Context, userHome string, probe AgyLoginProbe) map[string]string {
	home := filepath.Clean(strings.TrimSpace(userHome))
	if home == "" || !filepath.IsAbs(home) || home == "/" || probe == nil {
		return nil
	}
	discovered := make(map[string]string)

	// Local T3 Code isolated AGY subscription homes on this machine.
	t3Base := filepath.Join(home, ".t3", "userdata", "providers", "antigravity")
	if entries, err := os.ReadDir(t3Base); err == nil {
		for _, ent := range entries {
			if !ent.IsDir() {
				continue
			}
			usageHome := filepath.Join(t3Base, ent.Name(), "usage-home")
			if !isDir(usageHome) || !probe(ctx, usageHome) {
				continue
			}
			prof := sanitizeProfileToken("t3-" + shortPrefix(ent.Name(), 8))
			if !proto.ValidExecutionProfile(prof) {
				continue
			}
			key := proto.EngineHomeKey("agy", prof)
			discovered[key] = usageHome
		}
	}

	// Local manual Spawn AGY profile directories (~/.spawn-node/agy-homes/<name>).
	spawnAgyBase := filepath.Join(home, ".spawn-node", "agy-homes")
	if entries, err := os.ReadDir(spawnAgyBase); err == nil {
		for _, ent := range entries {
			if !ent.IsDir() {
				continue
			}
			prof := sanitizeProfileToken(ent.Name())
			if !proto.ValidExecutionProfile(prof) {
				continue
			}
			dir := filepath.Join(spawnAgyBase, ent.Name())
			if !probe(ctx, dir) {
				continue
			}
			key := proto.EngineHomeKey("agy", prof)
			discovered[key] = dir
		}
	}

	if len(discovered) == 0 {
		return nil
	}
	return discovered
}

// MergeDiscoveredHomes overlays discovered local homes beneath explicit config
// entries (explicit node.json entries always win) and skips any discovered
// directory whose cleaned or resolved path overlaps an explicit entry or an
// already-admitted discovered entry so auto-discovery never triggers
// engineHomeConflict at boot.
func MergeDiscoveredHomes(explicit, discovered map[string]string) map[string]string {
	if len(explicit) == 0 && len(discovered) == 0 {
		return nil
	}
	out := make(map[string]string, len(explicit)+len(discovered))
	var admitted []string
	overlapsAdmitted := func(dir string) bool {
		clean := filepath.Clean(dir)
		res := resolvePath(clean)
		for _, existing := range admitted {
			if withinPath(clean, existing) || withinPath(existing, clean) ||
				withinPath(res, existing) || withinPath(existing, res) {
				return true
			}
		}
		return false
	}
	for _, k := range slices.Sorted(maps.Keys(explicit)) {
		v := explicit[k]
		out[k] = v
		if v != "" {
			clean := filepath.Clean(v)
			admitted = append(admitted, clean)
			if res := resolvePath(clean); res != clean {
				admitted = append(admitted, res)
			}
		}
	}
	for _, k := range slices.Sorted(maps.Keys(discovered)) {
		if _, exists := out[k]; exists {
			continue
		}
		v := discovered[k]
		if v == "" || overlapsAdmitted(v) {
			continue
		}
		out[k] = v
		clean := filepath.Clean(v)
		admitted = append(admitted, clean)
		if res := resolvePath(clean); res != clean {
			admitted = append(admitted, res)
		}
	}
	return out
}

// filterSafeDiscoveredHomes keeps only discovered entries that do not overlap
// explicit homes, pass homeConflict (configured and canonical), and (when
// unattended) pass checkRootWrites. Conflicts are logged and skipped instead
// of failing node boot.
func filterSafeDiscoveredHomes(
	c *Config,
	disc map[string]string,
	homeConflict func(*Config) error,
	unattended bool,
	checkRoot func([]string) error,
	logf func(string, ...any),
) map[string]string {
	filtered := make(map[string]string, len(disc))
	for _, k := range slices.Sorted(maps.Keys(disc)) {
		dir := disc[k]
		cand := MergeDiscoveredHomes(c.AgentEngineHomes, map[string]string{k: dir})
		if cand[k] != dir {
			continue
		}
		candCanon := canonicalHomes(cand)
		if err := homeConflict(withHomes(c, cand)); err != nil {
			logf("local_profiles: skipping %s: %v", k, err)
			continue
		}
		if err := homeConflict(withHomes(c, candCanon)); err != nil {
			logf("local_profiles: skipping %s: %v", k, err)
			continue
		}
		if unattended && checkRoot != nil {
			if err := checkRoot([]string{dir, candCanon[k]}); err != nil {
				logf("local_profiles: skipping %s (root device): %v", k, err)
				continue
			}
		}
		filtered[k] = dir
	}
	return filtered
}

// ProfileLabels returns sorted "<engine>-profile:<profile>" labels for every
// valid profile home present in homes.
func ProfileLabels(homes map[string]string) []string {
	var labels []string
	for key, dir := range homes {
		eng, prof, ok := proto.SplitEngineHomeKey(key)
		if !ok || prof == "" || !validEngineHome(dir) {
			continue
		}
		labels = append(labels, eng+"-profile:"+prof)
	}
	slices.Sort(labels)
	return slices.Compact(labels)
}

// hasEngineHome reports whether homes contains either a default home for eng
// or any valid profile home "<eng>:<profile>".
func hasEngineHome(homes map[string]string, eng string) bool {
	if validEngineHome(homes[eng]) {
		return true
	}
	for key, dir := range homes {
		kEng, prof, ok := proto.SplitEngineHomeKey(key)
		if ok && kEng == eng && prof != "" && validEngineHome(dir) {
			return true
		}
	}
	return false
}

func isDir(path string) bool {
	fi, err := os.Stat(path)
	return err == nil && fi.IsDir()
}

func shortPrefix(s string, max int) string {
	if len(s) <= max {
		return s
	}
	return s[:max]
}

func sanitizeProfileToken(raw string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(strings.TrimSpace(raw)) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-' || r == '_' {
			b.WriteRune(r)
		}
	}
	out := b.String()
	if len(out) > 64 {
		out = out[:64]
	}
	return out
}
