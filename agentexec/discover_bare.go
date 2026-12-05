package agentexec

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"sort"
	"strconv"
	"strings"

	"github.com/thinkseek/spawn-node/agentobs"
	"github.com/thinkseek/spawn-node/proto"
)

type bareProcTarget struct {
	Local          string
	PID            int
	StartID        string
	Agent          string
	Entrypoint     string
	Cwd            string
	Argv           []string
	RSSKiB         uint64
	AgentStatus    proto.AgentStatus
	TranscriptPath string
}

type bareDiscoverResult struct {
	Summaries  []proto.NodeTerminalSummary
	Targets    map[string]bareProcTarget
	ClaimedPID map[int]struct{}
}

func discoverBareProcesses(
	procSnap *HostProcSnapshot,
	claudeSessions map[int]ClaudeSessionInfo,
	claimedPIDs map[int]struct{},
) bareDiscoverResult {
	res := bareDiscoverResult{
		Targets:    map[string]bareProcTarget{},
		ClaimedPID: map[int]struct{}{},
	}
	if procSnap == nil {
		return res
	}

	procs := make([]HostProc, len(procSnap.Procs))
	copy(procs, procSnap.Procs)
	sort.Slice(procs, func(i, j int) bool { return procs[i].PID < procs[j].PID })

	for _, p := range procs {
		if p.PID <= 1 {
			continue
		}
		if _, self := procSnap.SelfSubtree[p.PID]; self {
			continue
		}
		if _, claimed := claimedPIDs[p.PID]; claimed {
			continue
		}
		cm, hasClaude := claudeSessions[p.PID]
		agentName, entrypoint, ok := ClassifyAgentProcess(p)
		if !ok && hasClaude {
			agentName = "claude"
			entrypoint = cm.Entrypoint
			if entrypoint == "" {
				entrypoint = "cli"
			}
			ok = true
		}
		if !ok {
			continue
		}

		startID := strings.TrimSpace(p.StartID)
		localID := bareProcLocalID(p.PID, startID)
		cwd := strings.TrimSpace(p.Cwd)
		if cwd == "" && hasClaude {
			cwd = cm.Cwd
		}
		cwd = sanitizeWireText(agentobs.RedactString(cwd))

		argv := redactStringSlice(p.Argv)
		if len(argv) == 0 && p.Comm != "" {
			argv = []string{sanitizeWireText(agentobs.RedactString(p.Comm))}
		}
		title := fmt.Sprintf("%s (pid %d)", agentName, p.PID)
		if hasClaude && cm.Name != "" {
			title = fmt.Sprintf("%s (%s)", cm.Name, agentName)
		} else if cwd != "" {
			title = fmt.Sprintf("%s @ %s", agentName, cwd)
		}
		title = sanitizeWireText(agentobs.RedactString(title))

		status := proto.AgentStatusIdle
		var sessAttach *proto.BridgeSessionAttachment
		var sessBytes *uint64
		var sessMtime *int64
		transcriptPath := ""
		if hasClaude {
			status = cm.AgentStatus
			if cm.Entrypoint != "" {
				entrypoint = cm.Entrypoint
			}
			sessBytes = cm.SessionBytes
			sessMtime = cm.SessionMtimeMs
			transcriptPath = cm.TranscriptPath
			if transcriptPath != "" {
				sid := cm.SessionID
				sessAttach = &proto.BridgeSessionAttachment{
					Path:            sanitizeWireText(agentobs.RedactString(transcriptPath)),
					Format:          "claude_jsonl",
					Method:          "process_env_and_cwd",
					Confidence:      "matched_metadata",
					NativeSessionID: &sid,
					Cwd:             optStringPtr(cwd),
				}
			}
		}

		zeroRoots := 0
		discStatus := proto.BridgeSessionDiscoveryStatus{
			Status:       "no_matching_session_file",
			ScannedRoots: &zeroRoots,
		}
		if sessAttach != nil {
			discStatus = proto.BridgeSessionDiscoveryStatus{
				Status:     "attached",
				Method:     "process_env_and_cwd",
				Confidence: "matched_metadata",
			}
		}

		pidU32 := uint32(p.PID)
		agCopy := agentName
		reason := "unmanaged host process"
		epPtr := optStringPtr(sanitizeWireText(entrypoint))
		startPtr := optStringPtr(sanitizeWireText(startID))
		commCmd := optStringPtr(sanitizeWireText(agentobs.RedactString(p.Comm)))

		summary := proto.NodeTerminalSummary{
			Local:       localID,
			Origin:      proto.BridgeTerminalOrigin{Kind: "external"},
			Carrier:     proto.BridgeAgentCarrier{Kind: "bare_process", StartID: startPtr, Entrypoint: epPtr},
			ControlMode: proto.BridgeAgentControlMode{Mode: "observe_only", Reason: &reason},
			State:       proto.BridgeTerminalLiveState{State: "live", PID: &pidU32},
			Cwd:         cwd,
			Title:       title,
			Argv:        argv,
			Labels:      map[string]string{},
			Cols:        80,
			Rows:        24,
			Agent:       &agCopy,
			AgentStatus: status,
			Session:     sessAttach,
			Telemetry: &proto.BridgeTerminalTelemetry{
				ProcessCount:    1,
				ChildCount:      len(procSnap.Children[p.PID]),
				TotalRSSKiB:     p.RSSKiB,
				ActiveCommand:   commCmd,
				DiscoveryStatus: discStatus,
				SessionBytes:    sessBytes,
				SessionMtimeMs:  sessMtime,
			},
		}
		summary.Normalize()
		if err := summary.Validate(); err != nil {
			continue
		}

		res.ClaimedPID[p.PID] = struct{}{}
		res.Targets[localID] = bareProcTarget{
			Local:          localID,
			PID:            p.PID,
			StartID:        startID,
			Agent:          agentName,
			Entrypoint:     entrypoint,
			Cwd:            cwd,
			Argv:           argv,
			RSSKiB:         p.RSSKiB,
			AgentStatus:    status,
			TranscriptPath: transcriptPath,
		}
		res.Summaries = append(res.Summaries, summary)
	}
	return res
}

func bareProcLocalID(pid int, startID string) string {
	seed := startID
	if seed == "" {
		seed = "0"
	}
	sum := sha256.Sum256([]byte(seed))
	return "proc-" + strconv.Itoa(pid) + "-" + hex.EncodeToString(sum[:4])
}

func buildBareProcSnapshot(_ context.Context, target bareProcTarget) (*proto.RemoteRawSnapshot, *proto.BridgeRpcError) {
	var body string
	if target.TranscriptPath != "" {
		if tail, ok := readRedactedClaudeTranscriptTail(target.TranscriptPath, 64*1024); ok {
			body = tail
		}
	}
	if body == "" {
		body = fmt.Sprintf(
			"Unmanaged Host Process (observe-only)\nagent: %s\npid: %d\nentrypoint: %s\ncwd: %s\nrss_kib: %d\nargv: %s",
			target.Agent,
			target.PID,
			target.Entrypoint,
			target.Cwd,
			target.RSSKiB,
			strings.Join(target.Argv, " "),
		)
	}
	body = sanitizeWireText(agentobs.RedactString(body))
	how := "proc_inspect"
	ag := target.Agent
	title := fmt.Sprintf("%s (pid %d)", target.Agent, target.PID)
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
		AgentStatus: target.AgentStatus,
	}
	if !snapshotFitsWireBudget(snap) {
		fitted, ok := fitPlainTextSnapshotToBudget(*snap, body)
		if !ok {
			return nil, &proto.BridgeRpcError{Status: 502, Kind: "response_too_large", Message: "process snapshot exceeds wire cap"}
		}
		return &fitted, nil
	}
	return snap, nil
}
