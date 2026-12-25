package agentexec

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/thinkseek/spawn-node/agentobs"
	"github.com/thinkseek/spawn-node/proto"
)

type wrapHerdr struct {
	mu        sync.Mutex
	texts     []string
	sendErr   error
	alive     bool
	exitCode  *int
	exitCalls int
}

func (h *wrapHerdr) ServerStatus(context.Context) (ServerStatus, error) {
	return ServerStatus{Generation: ExpectedHerdrGeneration}, nil
}
func (h *wrapHerdr) ListTerminals(context.Context) ([]string, error) { return nil, nil }
func (h *wrapHerdr) GetTerminal(_ context.Context, _ string) (agentobs.HerdrTerminalInfo, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.exitCalls++
	return agentobs.HerdrTerminalInfo{Alive: h.alive, Exit: h.exitCode, PID: 4242}, nil
}
func (h *wrapHerdr) ReadTerminal(context.Context, string, int) (string, error) { return "", nil }
func (h *wrapHerdr) SendText(_ context.Context, _ string, text string) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.sendErr != nil {
		return h.sendErr
	}
	h.texts = append(h.texts, text)
	return nil
}
func (h *wrapHerdr) RunTerminal(context.Context, RunTerminalReq) (string, error) {
	return "a-wrap", nil
}
func (h *wrapHerdr) KillTerminal(context.Context, string) error { return nil }

func (h *wrapHerdr) sent() []string {
	h.mu.Lock()
	defer h.mu.Unlock()
	return append([]string(nil), h.texts...)
}

type wrapFakeTimer struct {
	C       chan time.Time
	stopped bool
}

func newWrapTestExecutor(t *testing.T, grace time.Duration) (*Executor, *wrapHerdr, *wrapFakeTimer, *time.Duration) {
	t.Helper()
	now := time.Unix(1_700_000_000, 0)
	var clockMu sync.Mutex
	clock := func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return now
	}
	ft := &wrapFakeTimer{C: make(chan time.Time, 1)}
	var delay time.Duration
	e, err := New(Config{
		Now:          clock,
		WrapUpGrace:  grace,
		PollInterval: 5 * time.Millisecond,
		newWrapTimer: func(d time.Duration) *wrapTimer {
			delay = d
			return &wrapTimer{C: ft.C, stop: func() bool { ft.stopped = true; return true }}
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	hc := &wrapHerdr{alive: true}
	return e, hc, ft, &delay
}

func wrapTestJob(t *testing.T, e *Executor, hc *wrapHerdr, timeoutS int64) *Job {
	t.Helper()
	g := &proto.Grant{
		JobID:      "agent-wrap-1",
		LeaseEpoch: 7,
		Kind:       proto.JobKindAgent,
		TimeoutS:   timeoutS,
	}
	j := e.newJob(g, proto.AgentGrantInputs{Engine: "claude"}, t.TempDir(), t.TempDir(),
		map[string]int64{"agent_claude": 1}, "claude")
	j.client = hc
	return j
}

func TestWrapUpLeadBounds(t *testing.T) {
	const minTimeout = time.Duration(WrapUpMinTimeoutS) * time.Second
	cases := []struct {
		name    string
		timeout time.Duration
		grace   time.Duration
		want    time.Duration
	}{
		{"default long", 3600 * time.Second, 120 * time.Second, 120 * time.Second},
		{"exact minimum timeout", minTimeout, 120 * time.Second, 120 * time.Second},
		{"just under minimum", minTimeout - time.Second, 120 * time.Second, 0},
		{"grace disabled", 3600 * time.Second, 0, 0},
		{"grace longer than half budget clamped", minTimeout, 600 * time.Second, minTimeout / 2},
		{"grace above half of long job clamped", 1000 * time.Second, 600 * time.Second, 500 * time.Second},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := wrapUpLead(tc.timeout, tc.grace); got != tc.want {
				t.Fatalf("wrapUpLead(%v,%v) = %v, want %v", tc.timeout, tc.grace, got, tc.want)
			}
		})
	}
}

func TestWrapUpLongJobArmsAndSendsOnceAtDeadlineMinusGrace(t *testing.T) {
	e, hc, ft, delay := newWrapTestExecutor(t, 120*time.Second)
	j := wrapTestJob(t, e, hc, 3600)

	ch, stop := j.armWrapUp(j.turnTimeout())
	defer stop()
	if ch == nil {
		t.Fatal("expected wrap-up timer for a 3600s job")
	}
	if got := *delay; got != 3600*time.Second-120*time.Second {
		t.Fatalf("timer delay = %v, want T-120s = %v", got, 3600*time.Second-120*time.Second)
	}
	if j.wrap.snapshot() != wrapUpArmed {
		t.Fatalf("state = %d, want armed", j.wrap.snapshot())
	}
	wantFireAt := e.cfg.Now().Add(3600*time.Second - 120*time.Second)
	j.wrap.mu.Lock()
	gotFireAt := j.wrap.fireAt
	j.wrap.mu.Unlock()
	if !gotFireAt.Equal(wantFireAt) {
		t.Fatalf("fireAt = %v, want %v", gotFireAt, wantFireAt)
	}

	// The timer fires: the loop would call the send handler.
	ft.C <- time.Now()
	j.sendWrapUpPTY("a-wrap")

	texts := hc.sent()
	if len(texts) != 1 {
		t.Fatalf("SendText calls = %d, want exactly 1", len(texts))
	}
	for _, want := range []string{"commit", ".spawn/report.md", "residual gaps"} {
		if !strings.Contains(strings.ToLower(texts[0]), want) {
			t.Fatalf("prompt missing %q: %q", want, texts[0])
		}
	}
	if j.wrap.snapshot() != wrapUpSent {
		t.Fatalf("state after send = %d, want sent", j.wrap.snapshot())
	}

	// Idempotent: a second fire/handler sends nothing.
	j.sendWrapUpPTY("a-wrap")
	if got := len(hc.sent()); got != 1 {
		t.Fatalf("second send produced %d texts, want 1", got)
	}
}

func TestWrapUpShortJobNotArmed(t *testing.T) {
	e, hc, _, _ := newWrapTestExecutor(t, 120*time.Second)
	j := wrapTestJob(t, e, hc, 300) // below the 600s threshold

	ch, stop := j.armWrapUp(j.turnTimeout())
	defer stop()
	if ch != nil {
		t.Fatal("short job must not arm a wrap-up timer")
	}
	if j.wrap.snapshot() != wrapUpNotArmed {
		t.Fatalf("state = %d, want not-armed", j.wrap.snapshot())
	}
	j.sendWrapUpPTY("a-wrap")
	if texts := hc.sent(); len(texts) != 0 {
		t.Fatalf("short job received prompt: %v", texts)
	}
}

func TestWrapUpDisabledByZeroGrace(t *testing.T) {
	e, hc, _, _ := newWrapTestExecutor(t, 0)
	j := wrapTestJob(t, e, hc, 3600)
	ch, stop := j.armWrapUp(j.turnTimeout())
	defer stop()
	if ch != nil {
		t.Fatal("zero grace must disable the wrap-up timer")
	}
}

func TestWrapUpNotSentWhenJobFinishing(t *testing.T) {
	cases := []struct {
		name string
		prep func(j *Job)
	}{
		{"pane exited", func(j *Job) { j.mu.Lock(); j.herdrExited = true; j.mu.Unlock() }},
		{"lease canceled", func(j *Job) { j.cancel() }},
		{"timed out reason", func(j *Job) { j.mu.Lock(); j.reason = "timed_out"; j.mu.Unlock() }},
		{"epoch drain", func(j *Job) { close(j.drainCh) }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			e, hc, _, _ := newWrapTestExecutor(t, 120*time.Second)
			j := wrapTestJob(t, e, hc, 3600)
			if _, stop := j.armWrapUp(j.turnTimeout()); stop != nil {
				defer stop()
			}
			tc.prep(j)
			j.sendWrapUpPTY("a-wrap")
			if texts := hc.sent(); len(texts) != 0 {
				t.Fatalf("finishing job received prompt: %v", texts)
			}
			if j.wrap.snapshot() == wrapUpSent {
				t.Fatal("state must not become sent for a finishing job")
			}
		})
	}
}

func TestWrapUpSendFailureStillSpendsClaim(t *testing.T) {
	e, hc, _, _ := newWrapTestExecutor(t, 120*time.Second)
	hc.sendErr = errors.New("spawn-hc unavailable")
	j := wrapTestJob(t, e, hc, 3600)
	if _, stop := j.armWrapUp(j.turnTimeout()); stop != nil {
		defer stop()
	}
	j.sendWrapUpPTY("a-wrap")
	if j.wrap.snapshot() != wrapUpSent {
		t.Fatalf("state = %d, want sent after attempt (never retried)", j.wrap.snapshot())
	}
	j.sendWrapUpPTY("a-wrap")
	if got := len(hc.sent()); got != 0 {
		t.Fatalf("failed send recorded %d texts", got)
	}
}

type wrapFakeDriver struct {
	mu        sync.Mutex
	steers    []string
	followups []string
	steerAck  TurnAck
	steerErr  error
}

func (d *wrapFakeDriver) Steer(_ context.Context, id, text string) (TurnAck, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.steers = append(d.steers, id+":"+text)
	return d.steerAck, d.steerErr
}
func (d *wrapFakeDriver) FollowUp(_ context.Context, id, text string) (TurnAck, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.followups = append(d.followups, id+":"+text)
	return TurnAck{MsgID: id, Disposition: "queued"}, nil
}

func (d *wrapFakeDriver) counts() (int, int) {
	d.mu.Lock()
	defer d.mu.Unlock()
	return len(d.steers), len(d.followups)
}

func strPtr(s string) *string { return &s }

func TestWrapUpStructuredSteer(t *testing.T) {
	e, _, _, _ := newWrapTestExecutor(t, 120*time.Second)
	j := wrapTestJob(t, e, nil, 3600)
	if _, stop := j.armWrapUp(j.turnTimeout()); stop != nil {
		defer stop()
	}
	d := &wrapFakeDriver{steerAck: TurnAck{MsgID: "x", Disposition: "steered"}}
	j.sendWrapUpStructured(d)
	steers, followups := d.counts()
	if steers != 1 || followups != 0 {
		t.Fatalf("steer=%d followup=%d, want 1/0", steers, followups)
	}
	// Idempotent.
	j.sendWrapUpStructured(d)
	if steers, _ := d.counts(); steers != 1 {
		t.Fatalf("second injection steered %d times", steers)
	}
}

func TestWrapUpStructuredFollowUpWhenNoActiveTurn(t *testing.T) {
	e, _, _, _ := newWrapTestExecutor(t, 120*time.Second)
	j := wrapTestJob(t, e, nil, 3600)
	if _, stop := j.armWrapUp(j.turnTimeout()); stop != nil {
		defer stop()
	}
	d := &wrapFakeDriver{steerAck: TurnAck{Disposition: "rejected", Reason: strPtr("turn is not active")}}
	j.sendWrapUpStructured(d)
	steers, followups := d.counts()
	if steers != 1 || followups != 1 {
		t.Fatalf("steer=%d followup=%d, want 1/1", steers, followups)
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.followups[0] == "" || !strings.Contains(strings.ToLower(d.followups[0]), "commit") {
		t.Fatalf("follow-up missing prompt: %q", d.followups[0])
	}
	if id := d.followups[0][:len("wrap-up-7-followup")]; id != "wrap-up-7-followup" {
		t.Fatalf("follow-up id = %q, want distinct id", id)
	}
}

func TestWrapUpStructuredQueuedAckIsNotRetried(t *testing.T) {
	e, _, _, _ := newWrapTestExecutor(t, 120*time.Second)
	j := wrapTestJob(t, e, nil, 3600)
	if _, stop := j.armWrapUp(j.turnTimeout()); stop != nil {
		defer stop()
	}
	// ACP-style codec that cannot steer: the driver itself queues the text.
	d := &wrapFakeDriver{steerAck: TurnAck{Disposition: "queued"}}
	j.sendWrapUpStructured(d)
	if steers, followups := d.counts(); steers != 1 || followups != 0 {
		t.Fatalf("steer=%d followup=%d, want 1/0", steers, followups)
	}
}

func TestWrapUpStructuredSkipsFinishingJob(t *testing.T) {
	e, _, _, _ := newWrapTestExecutor(t, 120*time.Second)
	j := wrapTestJob(t, e, nil, 3600)
	if _, stop := j.armWrapUp(j.turnTimeout()); stop != nil {
		defer stop()
	}
	j.cancel()
	d := &wrapFakeDriver{}
	j.sendWrapUpStructured(d)
	if steers, _ := d.counts(); steers != 0 {
		t.Fatalf("finishing structured job steered %d times", steers)
	}
}

func TestWrapUpReloadChangesFutureJobs(t *testing.T) {
	e, _, _, _ := newWrapTestExecutor(t, 120*time.Second)
	if got := e.WrapUpGrace(); got != 120*time.Second {
		t.Fatalf("initial grace = %v", got)
	}
	old := wrapTestJob(t, e, &wrapHerdr{alive: true}, 3600)
	oldCh, stopOld := old.armWrapUp(old.turnTimeout())
	defer stopOld()
	if oldCh == nil {
		t.Fatal("old job should be armed at 120s")
	}

	e.UpdateWrapUpGrace(0)
	if got := e.WrapUpGrace(); got != 0 {
		t.Fatalf("reloaded grace = %v, want 0", got)
	}
	disabled := wrapTestJob(t, e, &wrapHerdr{alive: true}, 3600)
	ch, stop := disabled.armWrapUp(disabled.turnTimeout())
	defer stop()
	if ch != nil {
		t.Fatal("job started after disable must not arm")
	}

	e.UpdateWrapUpGrace(60 * time.Second)
	enabled := wrapTestJob(t, e, &wrapHerdr{alive: true}, 3600)
	ch2, stop2 := enabled.armWrapUp(enabled.turnTimeout())
	defer stop2()
	if ch2 == nil {
		t.Fatal("job started after re-enable must arm")
	}
	enabled.wrap.mu.Lock()
	defer enabled.wrap.mu.Unlock()
	if enabled.wrap.fireAt.IsZero() {
		t.Fatal("fireAt not recorded after reload")
	}
}

// TestWrapUpPTYLoopFiresThroughSupervisionLoop drives the real PTY
// supervision loop with a fake timer and scripted herdr: the prompt is sent
// exactly once when the wrap timer fires, and the job then ends normally.
func TestWrapUpPTYLoopFiresThroughSupervisionLoop(t *testing.T) {
	e, hc, ft, _ := newWrapTestExecutor(t, 120*time.Second)
	j := wrapTestJob(t, e, hc, 3600)

	done := make(chan struct{})
	var exitCode *int
	var wrapErr string
	go func() {
		defer close(done)
		exitCode, wrapErr, _, _ = j.runAttempt(t.TempDir())
	}()

	select {
	case ft.C <- time.Now():
	case <-time.After(2 * time.Second):
		t.Fatal("wrap-up timer was not armed")
	}

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if len(hc.sent()) == 1 {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if got := hc.sent(); len(got) != 1 {
		t.Fatalf("prompt sent %d times, want 1", len(got))
	}

	// The agent finishes on its own after the prompt: the hard deadline is
	// untouched (turn timeout still the grant's 3600s) and the loop exits.
	code := 0
	hc.mu.Lock()
	hc.alive = false
	hc.exitCode = &code
	hc.mu.Unlock()

	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("supervision loop did not finish after pane exit")
	}
	if exitCode == nil || *exitCode != 0 {
		t.Fatalf("exitCode = %v, want 0", exitCode)
	}
	if wrapErr != "" {
		t.Fatalf("wrapErr = %q, want empty", wrapErr)
	}
	if got := hc.sent(); len(got) != 1 {
		t.Fatalf("prompt count after finish = %d, want 1", len(got))
	}
	if j.wrap.snapshot() != wrapUpSent {
		t.Fatalf("state = %d, want sent", j.wrap.snapshot())
	}
}

// TestWrapUpPTYLoopSkipsAlreadyFinishedJob: a pane that is gone before the
// wrap timer fires ends supervision without any prompt.
func TestWrapUpPTYLoopSkipsAlreadyFinishedJob(t *testing.T) {
	e, hc, _, _ := newWrapTestExecutor(t, 120*time.Second)
	code := 0
	hc.alive = false
	hc.exitCode = &code
	j := wrapTestJob(t, e, hc, 3600)

	done := make(chan struct{})
	go func() {
		defer close(done)
		_, _, _, _ = j.runAttempt(t.TempDir())
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("loop did not finish for an already-exited pane")
	}
	if texts := hc.sent(); len(texts) != 0 {
		t.Fatalf("finished job was sent the wrap-up prompt: %v", texts)
	}
	if j.wrap.snapshot() == wrapUpSent {
		t.Fatal("state must not become sent for a finished job")
	}
}
