package executor

import (
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/thinkseek/spawn-node/watchdog"
)

// w3Tiers is W3 pressure with ids (newest first) on L0.
type w3Tiers struct {
	mu  sync.Mutex
	ids []string
}

func (f *w3Tiers) PreOOM() bool              { return true }
func (*w3Tiers) L1Pressured() []string       { return nil }
func (*w3Tiers) L1ByAgeOn([]string) []string { return nil }
func (f *w3Tiers) L0ByAge() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.ids
}

// Review round 17 (P2-2): a gate still fetching its inputs is under the
// tier rules from its reservation on: W3 pressure kills it, its fetch is
// cancelled promptly, and it never ran.
func TestGateKilledByTierPressureWhilePreparing(t *testing.T) {
	h := newHarness(t)
	ctl := h.controller(fakeGate{}, nil)
	entered, release := make(chan struct{}), make(chan struct{})
	var once sync.Once
	h.gw.OnArtifact = func(d string, _ int, b []byte) []byte {
		if d == ctl.Digest {
			once.Do(func() { close(entered) })
			select {
			case <-release:
			case <-time.After(30 * time.Second):
			}
		}
		return b
	}
	t.Cleanup(func() { close(release) })
	g := h.grant(1, ctl, 60, nil)
	j, err := h.exec.Start(g, h.dir(g))
	if err != nil {
		t.Fatal(err)
	}
	job := j.(*Job)
	select {
	case <-entered:
	case <-time.After(20 * time.Second):
		t.Fatal("the fetch never started")
	}
	h.wd.Tiers = &w3Tiers{ids: []string{job.id}}
	start := time.Now()
	if got := h.wd.Tick(); got != job.id {
		t.Fatalf("W3 killed %q, want the preparing gate %s", got, job.id)
	}
	select {
	case <-job.Done():
	case <-time.After(10 * time.Second):
		t.Fatal("the preparing gate was not cancelled")
	}
	if d := time.Since(start); d > 5*time.Second {
		t.Fatalf("cancelled after %v", d)
	}
	if job.getReason() != watchdog.Reason || job.Pgid() > 0 {
		t.Fatalf("reason %q pgid %d", job.getReason(), job.Pgid())
	}
	if meta, _ := h.read(g); !strings.Contains(meta, `"exit_code":null`) || !strings.Contains(meta, `"wrapper_error":"`+watchdog.Reason+`"`) {
		t.Fatalf("a gate killed while preparing: %s", meta)
	}
	// Gone: no longer under the tier rules.
	if got := h.wd.Tick(); got != "" {
		t.Fatalf("the finished gate killed again: %q", got)
	}
}
