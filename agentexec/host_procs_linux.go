//go:build linux

package agentexec

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
)

func scanHostProcs(ctx context.Context) ([]HostProc, error) {
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return nil, err
	}
	uid := os.Getuid()
	pageKiB := uint64(os.Getpagesize()) / 1024
	if pageKiB == 0 {
		pageKiB = 4
	}
	out := make([]HostProc, 0, 128)
	for _, ent := range entries {
		if ctx.Err() != nil {
			break
		}
		pid, err := strconv.Atoi(ent.Name())
		if err != nil || pid <= 1 {
			continue
		}
		procDir := fmt.Sprintf("/proc/%d", pid)
		info, err := os.Stat(procDir)
		if err != nil {
			continue
		}
		st, ok := info.Sys().(*syscall.Stat_t)
		if !ok || int(st.Uid) != uid {
			continue
		}
		fields, ok := procStat(pid)
		if !ok || fields[0] == "Z" || fields[0] == "X" || fields[0] == "x" {
			continue
		}
		ppid, _ := strconv.Atoi(fields[1])
		rssPages, _ := strconv.ParseUint(fields[21], 10, 64)
		startID := ""
		if _, err := strconv.ParseUint(fields[19], 10, 64); err == nil {
			startID = "linux:" + fields[19]
		}
		comm := readProcComm(procDir)
		argv := readProcCmdline(procDir)
		hp := HostProc{
			PID:     pid,
			PPID:    ppid,
			UID:     uid,
			StartID: startID,
			Comm:    comm,
			Argv:    argv,
			RSSKiB:  rssPages * pageKiB,
		}
		if isHostProcCandidateArgv(argv, comm) {
			if cwd, err := os.Readlink(filepath.Join(procDir, "cwd")); err == nil {
				hp.Cwd = cwd
			}
			hp.AllowEnv = readProcAllowEnv(filepath.Join(procDir, "environ"))
		}
		out = append(out, hp)
	}
	return out, nil
}

func readProcComm(procDir string) string {
	b, err := os.ReadFile(filepath.Join(procDir, "comm"))
	if err != nil {
		return ""
	}
	return strings.TrimSpace(strings.ReplaceAll(string(b), "\x00", ""))
}

func readProcCmdline(procDir string) []string {
	b, err := os.ReadFile(filepath.Join(procDir, "cmdline"))
	if err != nil || len(b) == 0 {
		return nil
	}
	rawParts := bytes.Split(bytes.TrimRight(b, "\x00"), []byte{0})
	argv := make([]string, 0, len(rawParts))
	for _, part := range rawParts {
		if len(part) == 0 {
			continue
		}
		argv = append(argv, string(part))
	}
	return argv
}

func readProcAllowEnv(path string) map[string]string {
	b, err := os.ReadFile(path)
	if err != nil || len(b) == 0 {
		return nil
	}
	var allow map[string]string
	for _, entry := range bytes.Split(b, []byte{0}) {
		if len(entry) == 0 {
			continue
		}
		k, v, ok := strings.Cut(string(entry), "=")
		if !ok {
			continue
		}
		if _, wanted := strictHostEnvAllowlist[k]; wanted && v != "" {
			if allow == nil {
				allow = map[string]string{}
			}
			allow[k] = v
		}
	}
	return allow
}
