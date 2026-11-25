package leases_test

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/thinkseek/spawn-node/leases"
	"github.com/thinkseek/spawn-node/proto"
)

func open(t *testing.T, dir string) *leases.Manager {
	t.Helper()
	m, err := leases.Open(filepath.Join(dir, "state"), filepath.Join(dir, "results"), leases.Options{Grace: 200 * time.Millisecond, Logf: t.Logf})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(m.Close)
	return m
}

func grant(id string, epoch uint64) *proto.Grant {
	return &proto.Grant{JobID: id, LeaseEpoch: epoch, Kind: "gate", Cost: map[string]int64{"gate_sandbox": 1}}
}

// The table is rewritten whole on each change, through a temporary file
// and a rename; nothing temporary is left behind.
func TestTableRewrittenWhole(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "state"), 0o700); err != nil {
		t.Fatal(err)
	}
	m := open(t, dir)
	m.Add(grant("gate-aaaaaaaa", 1), proto.SignedGrant{Grant: "g", Sig: "s"}, "b", nil, time.Now(), time.Hour)
	m.Add(grant("gate-bbbbbbbb", 2), proto.SignedGrant{}, "b", nil, time.Now(), time.Hour)
	m.MarkFinished(proto.JobEpoch{JobID: "gate-bbbbbbbb", LeaseEpoch: 2}, 0)
	b, err := os.ReadFile(filepath.Join(dir, "state", leases.FileName))
	if err != nil {
		t.Fatal(err)
	}
	var f struct {
		V      int
		Leases []leases.Entry
	}
	if err := json.Unmarshal(b, &f); err != nil || f.V != 1 || len(f.Leases) != 2 || f.Leases[0].State != leases.Running || f.Leases[1].State != leases.Finished || f.Leases[0].Grant != "g" {
		t.Fatalf("table: %s (%v)", b, err)
	}
	ents, _ := os.ReadDir(filepath.Join(dir, "state"))
	for _, e := range ents {
		if strings.Contains(e.Name(), ".tmp") {
			t.Fatalf("temporary file left: %s", e.Name())
		}
	}
	fi, _ := os.Stat(filepath.Join(dir, "state", leases.FileName))
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("leases.json mode %v", fi.Mode())
	}
}

// A cooperative job ends on SIGTERM, well before the grace.
func TestKillGroupTermFirst(t *testing.T) {
	p, err := leases.StartCommand(exec.Command("sh", "-c", "sleep 300 & wait"))
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	leases.KillGroup(p, 5*time.Second)
	if el := time.Since(start); el > 3*time.Second {
		t.Fatalf("SIGTERM was not enough: %v", el)
	}
	select {
	case <-p.Done():
	default:
		t.Fatal("leader not reaped")
	}
}

// A self-fence fires on the monotonic deadline: beat send + ttl − 10 s.
func TestSelfFenceDeadline(t *testing.T) {
	dir := t.TempDir()
	os.MkdirAll(filepath.Join(dir, "state"), 0o700)
	m := open(t, dir)
	p, err := leases.StartCommand(exec.Command("sleep", "300"))
	if err != nil {
		t.Fatal(err)
	}
	sent := time.Now()
	je := proto.JobEpoch{JobID: "gate-deadline1", LeaseEpoch: 1}
	m.Add(grant(je.JobID, 1), proto.SignedGrant{}, "b", p, sent, 10*time.Second+400*time.Millisecond)
	running, _ := m.Snapshot()
	if want := sent.Add(400 * time.Millisecond); !running[0].Deadline.Equal(want) {
		t.Fatalf("deadline %v, want %v", running[0].Deadline, want)
	}
	m.Renew(je, sent.Add(300*time.Millisecond), 10*time.Second+400*time.Millisecond) // a later beat renews it
	time.Sleep(500 * time.Millisecond)
	if !m.Holds(je) {
		t.Fatal("fenced before the renewed deadline")
	}
	deadline := time.Now().Add(3 * time.Second)
	for m.Holds(je) && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if m.Holds(je) {
		t.Fatal("not self-fenced")
	}
	<-p.Done()
	if since := time.Since(sent); since < 700*time.Millisecond {
		t.Fatalf("fenced after %v", since)
	}
}

// NB4: a self-fence SIGKILLs a group that ignores SIGTERM within
// SelfFenceGrace of the deadline, inside SelfFenceMargin, even when the
// configured grace (the 10 s default) would reach the primary's expiry.
func TestSelfFenceKillInsideMargin(t *testing.T) {
	if leases.SelfFenceGrace >= leases.SelfFenceMargin {
		t.Fatalf("grace %v does not fit the margin %v", leases.SelfFenceGrace, leases.SelfFenceMargin)
	}
	if g := leases.KillGrace(leases.KillSelfFenced, 10*time.Second); g != leases.SelfFenceGrace {
		t.Fatalf("self-fence grace %v", g)
	}
	if g := leases.KillGrace(leases.KillFenced, 10*time.Second); g != 10*time.Second {
		t.Fatalf("fence grace %v", g)
	}
	dir := t.TempDir()
	os.MkdirAll(filepath.Join(dir, "state"), 0o700)
	m, err := leases.Open(filepath.Join(dir, "state"), filepath.Join(dir, "results"), leases.Options{Logf: t.Logf}) // default 10 s grace
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(m.Close)
	// SIGTERM is ignored by the shell and (inherited) by its children.
	p, err := leases.StartCommand(exec.Command("sh", "-c", "trap '' TERM; while :; do sleep 0.1; done"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		select {
		case <-p.Done(): // reaped: its pgid may be another process's now
		default:
			_ = syscall.Kill(-p.Pgid(), syscall.SIGKILL)
		}
	})
	ttl := leases.SelfFenceMargin + 200*time.Millisecond
	sent := time.Now()
	m.Add(grant("gate-selfkill1", 1), proto.SignedGrant{}, "b", p, sent, ttl)
	select {
	case <-p.Done():
	case <-time.After(ttl + leases.SelfFenceMargin):
		t.Fatal("group never killed")
	}
	expiry := sent.Add(ttl) // the earliest the primary's lease could expire
	if el := time.Now(); !el.Before(expiry) {
		t.Fatalf("SIGKILL landed %v after the lease could expire", el.Sub(expiry))
	}
	if el := time.Since(sent); el < 200*time.Millisecond+leases.SelfFenceGrace-time.Second {
		t.Fatalf("killed after %v: SIGTERM was not ignored?", el)
	}
}
