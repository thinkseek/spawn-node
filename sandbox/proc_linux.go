//go:build linux

package sandbox

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
)

const prSetChildSubreaper = 36

type procEntry struct {
	pid  int
	ppid int
	pgrp int
}

func enableChildSubreaper() error {
	_, _, e := syscall.Syscall(syscall.SYS_PRCTL, prSetChildSubreaper, 1, 0)
	if e != 0 {
		return e
	}
	return nil
}

func readProcEntry(pid int) (procEntry, bool) {
	b, err := os.ReadFile(filepath.Join("/proc", strconv.Itoa(pid), "stat"))
	if err != nil {
		return procEntry{}, false
	}
	raw := string(b)
	rparen := strings.LastIndexByte(raw, ')')
	if rparen < 0 || rparen+1 >= len(raw) {
		return procEntry{}, false
	}
	fields := strings.Fields(raw[rparen+1:])
	// After "(comm)", fields[0]=state, fields[1]=ppid, fields[2]=pgrp.
	if len(fields) < 3 {
		return procEntry{}, false
	}
	ppid, err1 := strconv.Atoi(fields[1])
	pgrp, err2 := strconv.Atoi(fields[2])
	if err1 != nil || err2 != nil {
		return procEntry{}, false
	}
	return procEntry{pid: pid, ppid: ppid, pgrp: pgrp}, true
}

func scanDescendants(rootPID int) []procEntry {
	if rootPID <= 1 {
		return nil
	}
	ents, err := os.ReadDir("/proc")
	if err != nil {
		return nil
	}
	byParent := make(map[int][]procEntry)
	for _, e := range ents {
		if !e.IsDir() {
			continue
		}
		pid, err := strconv.Atoi(e.Name())
		if err != nil || pid <= 1 || pid == rootPID {
			continue
		}
		pe, ok := readProcEntry(pid)
		if !ok {
			continue
		}
		byParent[pe.ppid] = append(byParent[pe.ppid], pe)
	}
	seen := map[int]bool{rootPID: true}
	queue := []int{rootPID}
	var out []procEntry
	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]
		for _, child := range byParent[cur] {
			if seen[child.pid] {
				continue
			}
			seen[child.pid] = true
			out = append(out, child)
			queue = append(queue, child.pid)
		}
	}
	return out
}

// DescendantPIDs returns all strict descendant PIDs of rootPID from /proc.
func DescendantPIDs(rootPID int) []int {
	descs := scanDescendants(rootPID)
	out := make([]int, len(descs))
	for i, d := range descs {
		out[i] = d.pid
	}
	return out
}

// KillProcessTree signals every strict descendant of rootPID (and any separate
// descendant process group such as setsid() children) with sig, returning the
// targeted descendant PIDs.
func KillProcessTree(rootPID int, sig syscall.Signal) []int {
	descs := scanDescendants(rootPID)
	if len(descs) == 0 {
		return nil
	}
	selfPID := os.Getpid()
	selfPgid := syscall.Getpgrp()
	rootPgid := 0
	if re, ok := readProcEntry(rootPID); ok {
		rootPgid = re.pgrp
	}
	pgrps := map[int]bool{}
	pids := make([]int, 0, len(descs))
	for _, d := range descs {
		pids = append(pids, d.pid)
		if d.pgrp > 1 && d.pgrp != selfPID && d.pgrp != selfPgid && d.pgrp != rootPID && d.pgrp != rootPgid {
			pgrps[d.pgrp] = true
		}
	}
	for pg := range pgrps {
		_ = syscall.Kill(-pg, sig)
	}
	for _, pid := range pids {
		if pid > 1 && pid != selfPID {
			_ = syscall.Kill(pid, sig)
		}
	}
	return pids
}

// ReapDescendants forcefully terminates and waits on any remaining strict
// descendants of rootPID (such as setsid() children adopted via subreaper) up
// to maxWait.
func ReapDescendants(rootPID int, maxWait time.Duration) {
	deadline := time.Now().Add(maxWait)
	for {
		for {
			var ws syscall.WaitStatus
			wpid, werr := syscall.Wait4(-1, &ws, syscall.WNOHANG, nil)
			if wpid <= 0 || werr != nil {
				break
			}
		}
		if len(KillProcessTree(rootPID, syscall.SIGKILL)) == 0 {
			return
		}
		if time.Now().After(deadline) {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
}
