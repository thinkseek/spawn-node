//go:build darwin

package agentexec

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

func scanHostProcs(ctx context.Context) ([]HostProc, error) {
	uid := os.Getuid()
	sCtx, cancel := context.WithTimeout(ctx, 1500*time.Millisecond)
	defer cancel()

	cmd := exec.CommandContext(sCtx, "/bin/ps", "-u", strconv.Itoa(uid), "-eo", "pid=,ppid=,uid=,rss=,tty=,lstart=,command=")
	cmd.Env = []string{"LC_ALL=C", "TZ=UTC"}
	out, err := cmd.Output()
	if err != nil {
		return nil, err
	}

	procs := parseDarwinPSLines(string(out), uid)
	var candPIDs []string
	candIdx := make(map[int]int)
	for i := range procs {
		if isHostProcCandidateArgv(procs[i].Argv, procs[i].Comm) {
			candIdx[procs[i].PID] = i
			candPIDs = append(candPIDs, strconv.Itoa(procs[i].PID))
			if len(candPIDs) >= 64 {
				break
			}
		}
	}
	if len(candPIDs) > 0 && ctx.Err() == nil {
		enrichDarwinCandidates(ctx, procs, candIdx, candPIDs)
	}
	return procs, nil
}

func parseDarwinPSLines(raw string, uid int) []HostProc {
	lines := strings.Split(raw, "\n")
	out := make([]HostProc, 0, len(lines))
	for _, line := range lines {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		fields := strings.Fields(line)
		// Columns: pid ppid uid rss tty Wday Mon Day HH:MM:SS YYYY command...
		if len(fields) < 11 {
			continue
		}
		pid, err1 := strconv.Atoi(fields[0])
		ppid, err2 := strconv.Atoi(fields[1])
		puid, err3 := strconv.Atoi(fields[2])
		rss, _ := strconv.ParseUint(fields[3], 10, 64)
		if err1 != nil || err2 != nil || err3 != nil || pid <= 1 || puid != uid {
			continue
		}
		tty := fields[4]
		startID := "darwin:" + strings.Join(fields[5:10], " ")
		argv := fields[10:]
		comm := ""
		if len(argv) > 0 {
			comm = filepath.Base(argv[0])
		}
		out = append(out, HostProc{
			PID:     pid,
			PPID:    ppid,
			UID:     puid,
			StartID: startID,
			Comm:    comm,
			Argv:    argv,
			TTY:     tty,
			RSSKiB:  rss,
		})
	}
	return out
}

func enrichDarwinCandidates(ctx context.Context, procs []HostProc, candIdx map[int]int, candPIDs []string) {
	pidCSV := strings.Join(candPIDs, ",")

	// 1. Targeted cwd via lsof -a -d cwd -F pn -p <pids>
	lCtx, lCancel := context.WithTimeout(ctx, 1200*time.Millisecond)
	lOut, lErr := exec.CommandContext(lCtx, "lsof", "-a", "-d", "cwd", "-F", "pn", "-p", pidCSV).Output()
	lCancel()
	if lErr == nil {
		parseDarwinLsofCwd(string(lOut), procs, candIdx)
	}

	// 2. Targeted strictly-allowlisted env via ps eww -p <pids> -o pid=,command=
	eCtx, eCancel := context.WithTimeout(ctx, 1200*time.Millisecond)
	eCmd := exec.CommandContext(eCtx, "/bin/ps", "eww", "-p", pidCSV, "-o", "pid=,command=")
	eCmd.Env = []string{"LC_ALL=C"}
	eOut, eErr := eCmd.Output()
	eCancel()
	if eErr == nil {
		parseDarwinPSEnv(string(eOut), procs, candIdx)
	}
}

func parseDarwinLsofCwd(raw string, procs []HostProc, candIdx map[int]int) {
	curPID := 0
	for _, line := range strings.Split(raw, "\n") {
		if len(line) < 2 {
			continue
		}
		switch line[0] {
		case 'p':
			curPID, _ = strconv.Atoi(strings.TrimSpace(line[1:]))
		case 'n':
			if idx, ok := candIdx[curPID]; ok {
				val := strings.TrimSpace(line[1:])
				if val != "" {
					procs[idx].Cwd = val
				}
			}
		}
	}
}

func parseDarwinPSEnv(raw string, procs []HostProc, candIdx map[int]int) {
	for _, line := range strings.Split(raw, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		sp := strings.IndexAny(line, " \t")
		if sp <= 0 {
			continue
		}
		pid, err := strconv.Atoi(line[:sp])
		if err != nil {
			continue
		}
		idx, ok := candIdx[pid]
		if !ok {
			continue
		}
		rest := line[sp+1:]
		for _, tok := range strings.Fields(rest) {
			k, v, hasEq := strings.Cut(tok, "=")
			if !hasEq || v == "" {
				continue
			}
			if _, wanted := strictHostEnvAllowlist[k]; wanted {
				if procs[idx].AllowEnv == nil {
					procs[idx].AllowEnv = map[string]string{}
				}
				procs[idx].AllowEnv[k] = v
			}
		}
	}
}
