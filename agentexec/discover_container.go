package agentexec

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os/exec"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/thinkseek/spawn-node/agentobs"
	"github.com/thinkseek/spawn-node/proto"
)

const (
	containerScanTTL    = 10 * time.Second
	containerCmdTimeout = 1500 * time.Millisecond
	maxContainersScan   = 24
)

type containerProcTarget struct {
	Local     string
	Runtime   string
	Container string
	Image     string
	PID       int
	Agent     string
	Argv      []string
}

type containerDiscoverResult struct {
	Summaries []proto.NodeTerminalSummary
	Targets   map[string]containerProcTarget
}

type containerDiscoverCache struct {
	mu      sync.Mutex
	ttl     time.Duration
	lastAt  time.Time
	lastRes containerDiscoverResult
	nowFn   func() time.Time
	scanFn  func(context.Context) containerDiscoverResult
}

func newContainerDiscoverCache() *containerDiscoverCache {
	c := &containerDiscoverCache{
		ttl:   containerScanTTL,
		nowFn: time.Now,
	}
	c.scanFn = c.scanHostContainers
	return c
}

func (c *containerDiscoverCache) Discover(ctx context.Context) containerDiscoverResult {
	if c == nil {
		return containerDiscoverResult{Targets: map[string]containerProcTarget{}}
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	now := c.nowFn()
	if !c.lastAt.IsZero() && now.Sub(c.lastAt) < c.ttl {
		return cloneContainerResult(c.lastRes)
	}
	res := c.scanFn(ctx)
	c.lastAt = c.nowFn()
	c.lastRes = res
	return cloneContainerResult(res)
}

func cloneContainerResult(in containerDiscoverResult) containerDiscoverResult {
	out := containerDiscoverResult{
		Summaries: make([]proto.NodeTerminalSummary, len(in.Summaries)),
		Targets:   make(map[string]containerProcTarget, len(in.Targets)),
	}
	copy(out.Summaries, in.Summaries)
	for k, v := range in.Targets {
		out.Targets[k] = v
	}
	return out
}

func (c *containerDiscoverCache) scanHostContainers(ctx context.Context) containerDiscoverResult {
	res := containerDiscoverResult{Targets: map[string]containerProcTarget{}}
	runtimes := []string{}
	for _, rt := range []string{"docker", "podman"} {
		if p := resolveExternalBinary(rt); p != "" {
			runtimes = append(runtimes, rt)
		}
	}
	if len(runtimes) == 0 {
		return res
	}
	bCtx, cancel := context.WithTimeout(ctx, containerCmdTimeout)
	defer cancel()

	for _, rt := range runtimes {
		bin := resolveExternalBinary(rt)
		if bin == "" || bCtx.Err() != nil {
			continue
		}
		cList, err := listRuntimeContainers(bCtx, bin)
		if err != nil || len(cList) == 0 {
			continue
		}
		for _, ctr := range cList {
			if bCtx.Err() != nil {
				break
			}
			topRows, err := listContainerTop(bCtx, bin, ctr.id)
			if err != nil {
				continue
			}
			for _, row := range topRows {
				summary, target, ok := buildContainerSummary(rt, ctr, row)
				if !ok {
					continue
				}
				res.Targets[summary.Local] = target
				res.Summaries = append(res.Summaries, summary)
			}
		}
	}
	sort.Slice(res.Summaries, func(i, j int) bool {
		return res.Summaries[i].Local < res.Summaries[j].Local
	})
	return res
}

type containerMeta struct {
	id    string
	name  string
	image string
}

type containerTopRow struct {
	pid  int
	argv []string
}

func listRuntimeContainers(ctx context.Context, bin string) ([]containerMeta, error) {
	cmd := exec.CommandContext(ctx, bin, "ps", "--format", "{{.ID}}\t{{.Names}}\t{{.Image}}")
	cmd.Env = sanitizedSubprocessEnv()
	out, err := cmd.Output()
	if err != nil {
		return nil, err
	}
	lines := strings.Split(string(out), "\n")
	var list []containerMeta
	for _, line := range lines {
		if len(list) >= maxContainersScan {
			break
		}
		line = strings.TrimRight(line, "\r")
		if line == "" {
			continue
		}
		cols := strings.SplitN(line, "\t", 3)
		if len(cols) < 2 {
			continue
		}
		id := strings.TrimSpace(cols[0])
		if !proto.IsSafeBridgeIdent(id, 64) {
			continue
		}
		name := strings.TrimSpace(cols[1])
		image := ""
		if len(cols) == 3 {
			image = strings.TrimSpace(cols[2])
		}
		list = append(list, containerMeta{id: id, name: name, image: image})
	}
	return list, nil
}

func listContainerTop(ctx context.Context, bin, containerID string) ([]containerTopRow, error) {
	if !proto.IsSafeBridgeIdent(containerID, 64) {
		return nil, fmt.Errorf("unsafe container id %q", containerID)
	}
	cmd := exec.CommandContext(ctx, bin, "top", containerID, "-eo", "pid,args")
	cmd.Env = sanitizedSubprocessEnv()
	out, err := cmd.Output()
	if err != nil {
		cmd = exec.CommandContext(ctx, bin, "top", containerID, "-o", "pid,args")
		cmd.Env = sanitizedSubprocessEnv()
		out, err = cmd.Output()
		if err != nil {
			return nil, err
		}
	}
	return parseContainerTopOutput(string(out)), nil
}

func parseContainerTopOutput(raw string) []containerTopRow {
	var rows []containerTopRow
	for _, line := range strings.Split(raw, "\n") {
		fields := strings.Fields(strings.TrimSpace(line))
		if len(fields) < 2 {
			continue
		}
		pid, err := strconv.Atoi(fields[0])
		if err != nil || pid <= 0 {
			continue // skips header line "PID COMMAND..."
		}
		rows = append(rows, containerTopRow{pid: pid, argv: fields[1:]})
	}
	return rows
}

func buildContainerSummary(rt string, ctr containerMeta, row containerTopRow) (proto.NodeTerminalSummary, containerProcTarget, bool) {
	ag, _, ok := ClassifyAgentProcess(HostProc{PID: maxInt(2, row.pid), Argv: row.argv})
	if !ok {
		return proto.NodeTerminalSummary{}, containerProcTarget{}, false
	}
	sum := sha256.Sum256([]byte(rt + ":" + ctr.id))
	localID := fmt.Sprintf("ctr-%s-%s-%d", rt, hex.EncodeToString(sum[:4]), row.pid)
	if !proto.IsSafeLocalTerminal(localID) {
		return proto.NodeTerminalSummary{}, containerProcTarget{}, false
	}
	cname := ctr.name
	if cname == "" {
		cname = ctr.id
	}
	cname = sanitizeWireText(agentobs.RedactString(cname))
	if len(cname) > 256 {
		cname = cname[:256]
	}
	title := sanitizeWireText(agentobs.RedactString(fmt.Sprintf("%s [%s:%s]", ag, rt, cname)))
	reason := "container process (observe-only)"
	pidU32 := uint32(row.pid)
	agCopy := ag

	summary := proto.NodeTerminalSummary{
		Local:       localID,
		Origin:      proto.BridgeTerminalOrigin{Kind: "external"},
		Carrier:     proto.BridgeAgentCarrier{Kind: "container_process", Runtime: rt, Container: cname},
		ControlMode: proto.BridgeAgentControlMode{Mode: "observe_only", Reason: &reason},
		State:       proto.BridgeTerminalLiveState{State: "live", PID: &pidU32},
		Cwd:         "",
		Title:       title,
		Argv:        redactStringSlice(row.argv),
		Labels:      map[string]string{},
		Cols:        80,
		Rows:        24,
		Agent:       &agCopy,
		AgentStatus: proto.AgentStatusUnknown,
		Telemetry: &proto.BridgeTerminalTelemetry{
			ProcessCount:    1,
			ActiveCommand:   optStringPtr(ag),
			DiscoveryStatus: proto.BridgeSessionDiscoveryStatus{Status: "remote_terminal_unscanned"},
		},
	}
	summary.Normalize()
	if err := summary.Validate(); err != nil {
		return proto.NodeTerminalSummary{}, containerProcTarget{}, false
	}
	target := containerProcTarget{
		Local:     localID,
		Runtime:   rt,
		Container: cname,
		Image:     sanitizeWireText(agentobs.RedactString(ctr.image)),
		PID:       row.pid,
		Agent:     ag,
		Argv:      summary.Argv,
	}
	return summary, target, true
}

func buildContainerSnapshot(target containerProcTarget) (*proto.RemoteRawSnapshot, *proto.BridgeRpcError) {
	body := sanitizeWireText(agentobs.RedactString(fmt.Sprintf(
		"Container Agent Process (observe-only)\nruntime: %s\ncontainer: %s\nimage: %s\nagent: %s\npid: %d\nargv: %s",
		target.Runtime,
		target.Container,
		target.Image,
		target.Agent,
		target.PID,
		strings.Join(target.Argv, " "),
	)))
	how := "container_top"
	ag := target.Agent
	title := fmt.Sprintf("%s (%s:%s)", target.Agent, target.Runtime, target.Container)
	pidU32 := uint32(target.PID)
	snap := &proto.RemoteRawSnapshot{
		Local:       target.Local,
		Origin:      proto.BridgeTerminalOrigin{Kind: "external"},
		State:       proto.BridgeTerminalLiveState{State: "live", PID: &pidU32},
		Cols:        80,
		Rows:        24,
		Title:       &title,
		RawText:     &body,
		How:         &how,
		Complete:    true,
		Agent:       &ag,
		AgentStatus: proto.AgentStatusUnknown,
	}
	if !snapshotFitsWireBudget(snap) {
		fitted, ok := fitPlainTextSnapshotToBudget(*snap, body)
		if !ok {
			return nil, &proto.BridgeRpcError{Status: 502, Kind: "response_too_large", Message: "container snapshot exceeds wire cap"}
		}
		return &fitted, nil
	}
	return snap, nil
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}
