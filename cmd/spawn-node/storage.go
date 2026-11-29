package main

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/thinkseek/spawn-node/internal/daemon"
	"github.com/thinkseek/spawn-node/internal/hostdisk"
	"github.com/thinkseek/spawn-node/internal/hostmem"
	"github.com/thinkseek/spawn-node/internal/readiness"
	"github.com/thinkseek/spawn-node/proto"
)

// storageReport is the host's storage as the daemon's beat reports it, and
// whether disks and memory would let the node take work. The gate
// executor's programs are gate_readiness's part, not this one's.
type storageReport struct {
	Memory         *proto.Memory         `json:"memory,omitempty"`
	Disks          []proto.Disk          `json:"disks,omitempty"`
	RootDiskMisuse *proto.RootDiskMisuse `json:"root_disk_misuse,omitempty"`
	UnreadyReasons []proto.UnreadyReason `json:"unready_reasons,omitempty"`
	Ready          bool                  `json:"ready"`
}

// Storage probe hooks, overridden in unit tests for deterministic hosts.
var (
	probeDisks  hostdisk.Host = hostdisk.Local{}
	probeMemory               = hostmem.Read
)

// evaluateStorage measures what the daemon would at its next beat: memory,
// disks, the root-disk advisory over the node's paths, and the disk and
// memory readiness floors (cfg's, or the defaults).
func evaluateStorage(root, casDir string, cfg *daemon.Config) *storageReport {
	if cfg == nil {
		cfg = &daemon.Config{}
	}
	workRoot, agentWork := cfg.WorkRoots(root)
	rep := &storageReport{}
	if s, err := probeMemory(); err == nil {
		rep.Memory = s.Telemetry()
	}
	paths := []hostdisk.Path{
		{Name: proto.PathCAS, Dir: casDir},
		{Name: proto.PathWorkRoot, Dir: workRoot},
		{Name: proto.PathTmpdir, Dir: filepath.Clean(os.TempDir())},
	}
	workDirs := []string{root, workRoot}
	if configHasAgent(cfg) {
		paths = append(paths, hostdisk.Path{Name: proto.PathAgentWorkRoot, Dir: agentWork})
		workDirs = append(workDirs, agentWork)
	}
	if disks, err := hostdisk.Discover(probeDisks); err == nil {
		rep.RootDiskMisuse = hostdisk.RootMisuse(probeDisks, disks, paths)
		rep.Disks = disks
	}
	rep.UnreadyReasons = readiness.New(readiness.Config{
		Floors: cfg.Floors(), WorkDirs: workDirs, Statfs: probeDisks.Statfs, Memory: probeMemory,
	}).Check()
	rep.Ready = len(rep.UnreadyReasons) == 0
	return rep
}

func writeStorageText(w io.Writer, s *storageReport) {
	fmt.Fprintf(w, "storage: ready=%t", s.Ready)
	if s.Memory != nil {
		fmt.Fprintf(w, " mem_total=%s mem_avail=%s ephemeral_ram_budget=%s",
			gibs(s.Memory.MemTotalBytes), gibs(s.Memory.MemAvailBytes), gibs(s.Memory.EphemeralRAMBudgetBytes))
	}
	fmt.Fprintln(w)
	for _, d := range s.Disks {
		fmt.Fprintf(w, "disk: mount=%q fs=%s role=%s read_only=%t total=%s avail=%s used=%d%%\n",
			d.MountPoint, d.FSType, d.Role, d.ReadOnly, gibs(d.TotalBytes), gibs(d.AvailBytes), d.UsedPct)
	}
	if m := s.RootDiskMisuse; m != nil {
		fmt.Fprintf(w, "root_disk_misuse: paths=%s recommend=%q\n", strings.Join(m.Paths, ","), m.Recommend)
	}
	if len(s.UnreadyReasons) > 0 {
		rs := make([]string, len(s.UnreadyReasons))
		for i, r := range s.UnreadyReasons {
			rs[i] = string(r)
		}
		fmt.Fprintf(w, "storage_unready: %s\n", strings.Join(rs, ","))
	}
}

// gibs prints bytes in GiB with one decimal.
func gibs(b int64) string { return fmt.Sprintf("%.1fGiB", float64(b)/(1<<30)) }
