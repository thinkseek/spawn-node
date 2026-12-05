package agentexec

import (
	"bytes"
	"os"
	"strconv"
	"strings"
)

// Placement is where herdr-core runs relative to spawn-node's own cgroup.
// Informational only: an in-place upgrade (hot reload PR-C2) keeps agents
// alive only if herdr lives outside spawn-node.service's cgroup, because
// KillMode=mixed SIGKILLs whatever is left there once the daemon exits.
type Placement int

const (
	// PlacementUnknown: it could not be determined (not Linux, no socket,
	// no peer credentials, cgroup v1 only).
	PlacementUnknown Placement = iota
	// PlacementSeparate: herdr-core is outside spawn-node's cgroup subtree
	// (e.g. a transient hc-* user unit); stopping spawn-node spares it.
	PlacementSeparate
	// PlacementShared: herdr-core is inside spawn-node's cgroup subtree;
	// stopping or restarting spawn-node kills it and its agents.
	PlacementShared
)

func (p Placement) String() string {
	switch p {
	case PlacementSeparate:
		return "separate"
	case PlacementShared:
		return "shared"
	default:
		return "unknown"
	}
}

// CgroupReport is one herdr-core placement check.
type CgroupReport struct {
	Placement Placement
	// Separate/Shared: herdr-core's cgroup v2 path; Unknown: why.
	Detail string
}

// String is the one log line for r.
func (r CgroupReport) String() string {
	switch r.Placement {
	case PlacementSeparate:
		return "herdr-core runs in " + r.Detail + ", outside spawn-node's cgroup: stopping spawn-node spares its agents"
	case PlacementShared:
		return "herdr-core runs in " + r.Detail + ", inside spawn-node's cgroup: stopping or upgrading spawn-node kills its agents (run spawn-hc as transient hc-* user units with KillMode=process)"
	default:
		return "herdr-core placement unknown: " + r.Detail
	}
}

// HerdrCgroup reports where the herdr-core answering sockPath (discovered
// when empty) runs relative to this process's cgroup. It opens one
// connection to read the peer's pid and sends nothing.
func HerdrCgroup(sockPath string) CgroupReport {
	if sockPath == "" {
		cands := DiscoverHerdrSockets(os.Environ())
		if len(cands) == 0 {
			return CgroupReport{Detail: "no herdr-core socket found"}
		}
		sockPath = cands[0]
	}
	if err := verifySocketOwnerAndMode(sockPath, false); err != nil {
		return CgroupReport{Detail: err.Error()}
	}
	pid, err := socketPeerPID(sockPath)
	if err != nil {
		return CgroupReport{Detail: err.Error()}
	}
	self, ok := readCgroup2("self")
	if !ok {
		return CgroupReport{Detail: "own cgroup v2 path unreadable"}
	}
	peer, ok := readCgroup2(strconv.Itoa(pid))
	if !ok {
		return CgroupReport{Detail: "herdr-core cgroup v2 path unreadable"}
	}
	return CgroupReport{Placement: classifyPlacement(self, peer), Detail: peer}
}

// classifyPlacement: peer shares self's fate iff it is self's cgroup or
// one below it. Under a private cgroup namespace the kernel can report
// cgroup paths relative to the namespace root, including the literal
// "/.." or "/../..." spelling for a peer outside the root (when self is
// "/") — those are Separate. But the same "/.." spelling can also be the
// real shared path of this process's own cgroup (self == "/../worker") or
// a subtree of it ("/../worker/agent"), so exact-self and subtree matches
// take precedence; only when self is the namespace root "/" does a "/.."
// peer escape the subtree and count as Separate.
func classifyPlacement(self, peer string) Placement {
	if peer == self {
		return PlacementShared
	}
	if self == "/" {
		if peer == "/.." || strings.HasPrefix(peer, "/../") {
			return PlacementSeparate
		}
		return PlacementShared
	}
	if strings.HasPrefix(peer, self+"/") {
		return PlacementShared
	}
	return PlacementSeparate
}

// parseCgroup2 returns the unified-hierarchy path from a /proc/<pid>/cgroup
// file: the "0::<path>" line.
func parseCgroup2(b []byte) (string, bool) {
	for _, line := range bytes.Split(b, []byte("\n")) {
		if p, ok := bytes.CutPrefix(line, []byte("0::")); ok && len(p) > 0 && p[0] == '/' {
			return string(p), true
		}
	}
	return "", false
}

func readCgroup2(pid string) (string, bool) {
	b, err := os.ReadFile("/proc/" + pid + "/cgroup")
	if err != nil {
		return "", false
	}
	return parseCgroup2(b)
}
