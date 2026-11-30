package agentexec_test

import (
	"testing"
	"time"

	"github.com/thinkseek/spawn-node/agentexec"
)

// Blind clears when supervision stops, deadline or not.
func TestBlindClearedWhenSupervisionStops(t *testing.T) {
	r := newBlindRig(t, 0) // 30 s window
	r.mode.Store("down")
	waitFor(t, 2*time.Second, "blind", r.blind)
	r.job.(*agentexec.Job).Cancel("test")
	select {
	case <-r.job.Done():
	case <-time.After(5 * time.Second):
		t.Fatal("job did not stop")
	}
	if r.blind() {
		t.Fatal("Blind() still true after supervision stopped")
	}
}

// An answer claiming a live terminal without its pid, from any HerdrAPI,
// is definite: it never clears strikes or an outage.
func TestLiveTerminalWithoutPIDStrikes(t *testing.T) {
	for _, midOutage := range []bool{false, true} {
		r := newBlindRig(t, 0)
		if midOutage {
			r.mode.Store("down")
			waitFor(t, 2*time.Second, "blind", r.blind)
		}
		start := time.Now()
		r.mode.Store("nopid")
		r.meta(t)
		if el := time.Since(start); el > 2*time.Second || r.blind() || !r.logged("terminal.get failed (3/3)") {
			t.Fatalf("mid_outage=%v: no-pid answer tolerated (%s): %s", midOutage, el, r.logs.String())
		}
		if midOutage != r.logged("definite error; strikes resume") {
			t.Fatalf("mid_outage=%v: end of tolerance: %s", midOutage, r.logs.String())
		}
	}
}
