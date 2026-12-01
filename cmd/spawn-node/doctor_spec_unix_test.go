//go:build unix

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/thinkseek/spawn-node/enroll"
	d6cas "github.com/thinkseek/spawn-node/internal/cas"
	"github.com/thinkseek/spawn-node/proto"
)

// doctorRoot is a root with a healthy CAS and a state directory whose
// spec.json plant makes; the sandbox probes say isolation is available,
// so only the enrolled spec can make the report unhealthy.
func doctorRoot(t *testing.T, plant func(path string)) string {
	t.Helper()
	origNSSup, origBwrap := probeSandboxSupported, probeBwrap
	t.Cleanup(func() { probeSandboxSupported, probeBwrap = origNSSup, origBwrap })
	probeSandboxSupported = func() bool { return true }
	probeBwrap = func(context.Context, bool) bwrapReport { return bwrapReport{Found: true, Runnable: true} }
	root := t.TempDir()
	if _, err := d6cas.Open(filepath.Join(root, "cas")); err != nil {
		t.Fatal(err)
	}
	stateDir := filepath.Join(root, "state")
	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		t.Fatal(err)
	}
	plant(filepath.Join(stateDir, enroll.SpecFile))
	return root
}

// runDoctor runs doctor --json --strict (with args), failing the test if it
// does not return within a few seconds.
func runDoctor(t *testing.T, root string, args ...string) (int, diagnosticReport) {
	t.Helper()
	type result struct {
		code int
		out  []byte
	}
	done := make(chan result, 1)
	go func() {
		var out, errb bytes.Buffer
		code := run(append([]string{"doctor", "--root", root, "--json", "--strict"}, args...), nil, &out, &errb)
		done <- result{code, out.Bytes()}
	}()
	select {
	case r := <-done:
		var rep diagnosticReport
		if err := json.Unmarshal(r.out, &rep); err != nil {
			t.Fatalf("doctor output: %v\n%s", err, r.out)
		}
		return r.code, rep
	case <-time.After(10 * time.Second):
		t.Fatal("doctor hung")
	}
	return 0, diagnosticReport{}
}

// A spec.json the daemon cannot merge (a budget past the wire's integers,
// 2^53) is a tmpfs_budget_issue, with or without --config: unhealthy.
func TestDoctorReportsUnmergeableEnrolledSpec(t *testing.T) {
	spec := `{"v":1,"name":"n","cell_id":"c0","labels":["linux"],"resources_total":{"cores":1,"mem_mb":1,"disk_mb":1},"capacities_total":{"gate_sandbox":2},"tmpfs_budget_mb":9007199254740992}`
	for _, withConfig := range []bool{false, true} {
		root := doctorRoot(t, func(p string) {
			if err := os.WriteFile(p, []byte(spec), 0o600); err != nil {
				t.Fatal(err)
			}
		})
		var args []string
		if withConfig {
			cfgPath := filepath.Join(root, "agent.json")
			if err := os.WriteFile(cfgPath, []byte(`{"labels":["linux"]}`), 0o600); err != nil {
				t.Fatal(err)
			}
			args = []string{"--config", cfgPath}
		}
		code, rep := runDoctor(t, root, args...)
		if code == exitOK || rep.Healthy || rep.TmpfsBudgetIssue == "" {
			t.Fatalf("with config %v: exit %d healthy %v issue %q", withConfig, code, rep.Healthy, rep.TmpfsBudgetIssue)
		}
	}
}

// A FIFO at state/spec.json is reported, never opened: doctor returns
// promptly, unhealthy.
func TestDoctorDoesNotOpenAFIFOSpec(t *testing.T) {
	root := doctorRoot(t, func(p string) {
		if err := syscall.Mkfifo(p, 0o600); err != nil {
			t.Fatal(err)
		}
	})
	code, rep := runDoctor(t, root)
	if code == exitOK || rep.Healthy || !strings.Contains(rep.TmpfsBudgetIssue, "not a regular file") {
		t.Fatalf("FIFO spec: exit %d healthy %v issue %q", code, rep.Healthy, rep.TmpfsBudgetIssue)
	}
}

// Control: a valid spec.json in range is healthy in the same setup.
func TestDoctorHealthyWithValidEnrolledSpec(t *testing.T) {
	root := doctorRoot(t, func(p string) {
		spec := `{"v":1,"name":"n","cell_id":"c0","labels":["linux"],"resources_total":{"cores":1,"mem_mb":1,"disk_mb":1},"capacities_total":{"gate_sandbox":2},"tmpfs_budget_mb":65536}`
		if err := os.WriteFile(p, []byte(spec), 0o600); err != nil {
			t.Fatal(err)
		}
	})
	if code, rep := runDoctor(t, root); code != exitOK || !rep.Healthy || rep.TmpfsBudgetIssue != "" {
		t.Fatalf("valid spec: exit %d healthy %v issue %q", code, rep.Healthy, rep.TmpfsBudgetIssue)
	}
}

// A symlinked spec.json is refused (never followed), and one over the
// read bound fails cleanly; both are unhealthy.
func TestDoctorRefusesSymlinkedAndOversizedSpec(t *testing.T) {
	valid := `{"v":1,"name":"n","cell_id":"c0","labels":["linux"],"resources_total":{"cores":1,"mem_mb":1,"disk_mb":1},"capacities_total":{"gate_sandbox":2},"tmpfs_budget_mb":65536}`
	root := doctorRoot(t, func(p string) {
		target := filepath.Join(filepath.Dir(p), "elsewhere.json")
		if err := os.WriteFile(target, []byte(valid), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(target, p); err != nil {
			t.Fatal(err)
		}
	})
	if code, rep := runDoctor(t, root); code == exitOK || rep.Healthy || rep.TmpfsBudgetIssue == "" {
		t.Fatalf("symlinked spec: exit %d healthy %v issue %q", code, rep.Healthy, rep.TmpfsBudgetIssue)
	}
	orig := enrolledSpecLimit
	t.Cleanup(func() { enrolledSpecLimit = orig })
	root = doctorRoot(t, func(p string) {
		if err := os.WriteFile(p, []byte(valid), 0o600); err != nil {
			t.Fatal(err)
		}
	})
	enrolledSpecLimit = int64(len(valid))
	if code, rep := runDoctor(t, root); code != exitOK || !rep.Healthy {
		t.Fatalf("spec at the bound: exit %d healthy %v issue %q", code, rep.Healthy, rep.TmpfsBudgetIssue)
	}
	enrolledSpecLimit = int64(len(valid)) - 1
	if code, rep := runDoctor(t, root); code == exitOK || rep.Healthy || !strings.Contains(rep.TmpfsBudgetIssue, "over") {
		t.Fatalf("oversized spec: exit %d healthy %v issue %q", code, rep.Healthy, rep.TmpfsBudgetIssue)
	}
	// The real bound is the protocol's spec cap: one byte over it (valid
	// JSON padded with spaces) is refused, at it accepted.
	enrolledSpecLimit = orig
	for _, size := range []int{proto.MaxSpecBody, proto.MaxSpecBody + 1} {
		root = doctorRoot(t, func(p string) {
			if err := os.WriteFile(p, append([]byte(valid), bytes.Repeat([]byte(" "), size-len(valid))...), 0o600); err != nil {
				t.Fatal(err)
			}
		})
		code, rep := runDoctor(t, root)
		if over := size > proto.MaxSpecBody; over != strings.Contains(rep.TmpfsBudgetIssue, "over") || over == (code == exitOK) {
			t.Fatalf("spec of %d bytes: exit %d healthy %v issue %q", size, code, rep.Healthy, rep.TmpfsBudgetIssue)
		}
	}
}
