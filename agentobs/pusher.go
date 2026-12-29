package agentobs

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"sync"
	"time"

	"github.com/thinkseek/spawn-node/internal/transport"
	"github.com/thinkseek/spawn-node/proto"
)

const (
	// MaxBatchEvents caps entries per POST /node/v1/agent-events request.
	MaxBatchEvents = proto.MaxAgentEventsBatch
	// MaxBatchBytes caps marshaled request body bytes comfortably below 256 KiB.
	MaxBatchBytes = 220 * 1024
	// DefaultFlushInterval sets the background batching tick. Raised from
	// 1 s to 2 s on the perf/network-100x track: agent-events batches are
	// already size-bounded (MaxBatchBytes) and FlushThrough still flushes
	// immediately on demand, so the longer tick halves steady-state
	// request count without adding observable latency to tracked events.
	DefaultFlushInterval = 2 * time.Second
	// DefaultRequestTimeout bounds a single POST /node/v1/agent-events call.
	DefaultRequestTimeout = 10 * time.Second
	// DefaultMaxQueuePerTerminal caps queued events per terminal before dropping oldest.
	DefaultMaxQueuePerTerminal = 1000
)

// Signer creates envelope-signed HTTP requests sharing the node's monotonic seq.
type Signer interface {
	NewRequest(method, target string, body []byte) (*proto.SignedRequest, error)
}

// PusherConfig configures an agent event batch pusher.
type PusherConfig struct {
	Gateway             *transport.Gateway
	Signer              Signer
	Primary             ed25519.PublicKey
	CellID              string
	Cursors             *CursorStore
	FlushInterval       time.Duration
	RequestTimeout      time.Duration
	MaxQueuePerTerminal int
	Backoff             transport.BackoffPolicy
	Edge                func(edge string)
	OnTelemetry         func()
	Logf                func(format string, a ...any)
}

type queuedItem struct {
	id        uint64
	entry     proto.AgentEventEntry
	fidelity  string
	latestKey string
	// protected: never evicted to make room (usage, a tracked event); it
	// holds one of the terminal's QueueCap protected slots.
	protected bool
	// ack (tracked events only, buffered 1) receives the item's fate once:
	// true on the signed 200 that acknowledged it, false when it is
	// dropped (evicted, refused as poison, its batch never acknowledged).
	ack chan bool
}

// resolve sends the item's fate to its ack, if tracked (once: each item leaves
// the queue once).
func (it queuedItem) resolve(ok bool) {
	if it.ack != nil {
		it.ack <- ok
	}
}

// holdsRoom: the item takes a protected slot.
func (it queuedItem) holdsRoom() bool { return it.protected || it.fidelity == UsageFidelity }

type termQueue struct {
	items        []queuedItem
	failures     int
	next         time.Time
	waitBeat     bool
	inFlight     bool
	inFlightDone chan struct{}
	// inFlightLastID is the last item of the snapshot a flush took (0:
	// none), set before the queue is unlocked: a usage item up to it
	// evicted while the flush is out has its id kept in inFlightEvicted.
	// A signed 200 delivered those up to the batch's last item; the rest,
	// and all of them on any other end, are lost.
	inFlightLastID  uint64
	inFlightEvicted []queuedItem // usage and tracked items only
}

// Pusher buffers, redacts, splits, signs, and pushes `agent.observed` batches
// to `/node/v1/agent-events`, advancing atomic cursors only on signed 200 answers.
type Pusher struct {
	cfg PusherConfig

	mu            sync.Mutex
	queues        map[string]*termQueue
	acked         map[string]uint64 // per terminal: AckedID
	nextID        uint64
	droppedEvents uint64
	// lostUsage counts, per terminal and for good, the usage entries
	// (UsageFidelity) that left the queue without the gateway's signed
	// acknowledgement: evicted at the queue cap, or refused with 400/413.
	lostUsage map[string]uint64
	telemetry transport.Counters
	wake      chan struct{}
	// usageReport is the gateway's negotiated capability: a usage report
	// is queued only while the last signed answer advertised it.
	usageReport bool
}

// SetUsageReportEnabled records whether the gateway's last signed answer
// advertised the usage-report extension. A rolled-back gateway (or none)
// advertises nothing, so the node stops sending reports at once.
func (p *Pusher) SetUsageReportEnabled(enabled bool) {
	p.mu.Lock()
	p.usageReport = enabled
	p.mu.Unlock()
}

// UsageReportEnabled reports whether the gateway advertised the
// usage-report extension in its last signed answer.
func (p *Pusher) UsageReportEnabled() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.usageReport
}

// NewPusher constructs a Pusher with safe defaults.
func NewPusher(cfg PusherConfig) (*Pusher, error) {
	if cfg.CellID == "" {
		cfg.CellID = "c0"
	}
	if cfg.FlushInterval <= 0 {
		cfg.FlushInterval = DefaultFlushInterval
	}
	if cfg.RequestTimeout <= 0 {
		cfg.RequestTimeout = DefaultRequestTimeout
	}
	if cfg.MaxQueuePerTerminal <= 0 {
		cfg.MaxQueuePerTerminal = DefaultMaxQueuePerTerminal
	}
	if cfg.Backoff == (transport.BackoffPolicy{}) {
		cfg.Backoff = transport.DefaultBackoffPolicy()
	} else if err := cfg.Backoff.Validate(); err != nil {
		return nil, fmt.Errorf("agentobs: backoff: %w", err)
	}
	if cfg.Logf == nil {
		cfg.Logf = func(string, ...any) {}
	}
	return &Pusher{
		cfg:       cfg,
		queues:    map[string]*termQueue{},
		lostUsage: map[string]uint64{},
		wake:      make(chan struct{}, 1),
	}, nil
}

// TelemetrySnapshot returns accumulated push refusal/backoff counters.
func (p *Pusher) TelemetrySnapshot() transport.Counters {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.telemetry
}

// DroppedCount returns total events dropped due to per-terminal queue caps.
func (p *Pusher) DroppedCount() uint64 {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.droppedEvents
}

// Notify wakes Run to flush queued items or retry waiting queues (e.g. after beat ACK).
func (p *Pusher) Notify() {
	p.mu.Lock()
	for _, q := range p.queues {
		q.waitBeat = false
	}
	p.mu.Unlock()
	select {
	case p.wake <- struct{}{}:
	default:
	}
}

// Enqueue buffers redacted events for node-local terminal and schedules flush.
func (p *Pusher) Enqueue(terminal, fidelity, latestKey string, entries ...proto.AgentEventEntry) error {
	_, _, _, err := p.enqueue(terminal, fidelity, latestKey, enqueuePlain, entries)
	return err
}

// EnqueueKept is Enqueue reporting whether every entry is still queued:
// false when making room evicted one of them at once (a queue full of
// protected events), so a caller never names an event as its latest
// that was never queued.
func (p *Pusher) EnqueueKept(terminal, fidelity, latestKey string, entries ...proto.AgentEventEntry) (bool, error) {
	_, _, kept, err := p.enqueue(terminal, fidelity, latestKey, enqueuePlain, entries)
	return kept, err
}

// TryEnqueueProtected queues one event for terminal as a protected,
// tracked one (sharing usage's QueueCap protected slots: never evicted)
// unless the terminal's queue holds QueueCap protected events already
// (false, nothing queued: FlushForProtectedRoom first). ack receives its
// fate once: true on the signed 200 that acknowledged it, false when it
// is dropped.
func (p *Pusher) TryEnqueueProtected(terminal, fidelity, latestKey string, ev proto.AgentEventEntry) (id uint64, ack <-chan bool, ok bool, err error) {
	id, ch, ok, err := p.enqueue(terminal, fidelity, latestKey, enqueueTracked, []proto.AgentEventEntry{ev})
	return id, ch, ok, err
}

// TryEnqueueUsage queues one usage event for terminal unless its queue
// already holds QueueCap usage events: then it queues nothing, evicts
// nothing and reports false (the caller keeps the line and tries again
// once the gateway has acknowledged some). Queued, it evicts only
// non-usage events to stay within the cap, and returns the event's id
// (ids only grow: FlushThrough waits for it). Atomic: jobs sharing a
// terminal never evict each other's usage.
func (p *Pusher) TryEnqueueUsage(terminal, latestKey string, ev proto.AgentEventEntry) (id uint64, ok bool, err error) {
	id, _, ok, err = p.enqueue(terminal, UsageFidelity, latestKey, enqueueRoom, []proto.AgentEventEntry{ev})
	return id, ok, err
}

// AckedID is the last event id of terminal a signed 200 acknowledged.
func (p *Pusher) AckedID(terminal string) uint64 {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.acked[terminal]
}

// LastQueuedID is the id of the last event queued for terminal now (0:
// none): what FlushThrough settles to deliver everything queued so far,
// never what is queued after.
func (p *Pusher) LastQueuedID(terminal string) uint64 {
	p.mu.Lock()
	defer p.mu.Unlock()
	if q := p.queues[terminal]; q != nil && len(q.items) > 0 {
		return q.items[len(q.items)-1].id
	}
	return 0
}

// settledThroughLocked reports no event of terminal up to id still
// queued (sent or not), nor evicted from a batch still out (its fate the
// batch's answer): each was acknowledged, or lost (UsageLost counts
// usage). p.mu held.
func (p *Pusher) settledThroughLocked(terminal string, id uint64) bool {
	q := p.queues[terminal]
	if q == nil {
		return true
	}
	if q.inFlight {
		for _, it := range q.inFlightEvicted {
			if it.id <= id {
				return false
			}
		}
	}
	return len(q.items) == 0 || q.items[0].id > id
}

// FlushThrough pushes terminal's queue until no event up to id is left in
// it (each acknowledged or lost: AckedID, UsageLost tell which), never
// waiting for later ones (another job's, queued meanwhile); transient
// failures are retried every 50ms until ctx ends.
func (p *Pusher) FlushThrough(ctx context.Context, terminal string, id uint64) error {
	return p.flushUntil(ctx, terminal, func() bool { return p.settledThroughLocked(terminal, id) })
}

// FlushForUsageRoom pushes terminal's queue until a usage event can be
// queued (FlushForProtectedRoom: usage holds protected slots).
func (p *Pusher) FlushForUsageRoom(ctx context.Context, terminal string, maxQ int) error {
	return p.FlushForProtectedRoom(ctx, terminal, maxQ)
}

// FlushForProtectedRoom pushes terminal's queue until it holds fewer than
// maxQ protected events (maxQ <= 0: no bound), retrying as FlushThrough
// does.
func (p *Pusher) FlushForProtectedRoom(ctx context.Context, terminal string, maxQ int) error {
	return p.flushUntil(ctx, terminal, func() bool { return maxQ <= 0 || protectedQueued(p.queues[terminal]) < maxQ })
}

// refusalRetry spaces flushes after a signed refusal that keeps the
// batch (beat_first: the next beat comes first).
const refusalRetry = time.Second

// flushUntil pushes terminal's batches until doneLocked (checked with
// p.mu held: also before each batch flushOneTerminal starts, and after
// waiting for one out, so no batch is sent once it holds).
func (p *Pusher) flushUntil(ctx context.Context, terminal string, doneLocked func() bool) error {
	done := func() bool {
		p.mu.Lock()
		defer p.mu.Unlock()
		return doneLocked()
	}
	for !done() {
		if err := ctx.Err(); err != nil {
			return err
		}
		more, err := p.flushOneTerminal(ctx, terminal, true, doneLocked)
		if err == nil {
			continue
		}
		if done() {
			return nil
		}
		wait := 50 * time.Millisecond // transient: swiftly, as FlushTerminal
		if !more {
			wait = refusalRetry
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(wait):
		}
	}
	return nil
}

// PendingUsage is how many of terminal's QueueCap protected slots are
// taken (usage and tracked events, unsent or in a batch not acknowledged
// yet): what a usage event waits for room among.
func (p *Pusher) PendingUsage(terminal string) int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return protectedQueued(p.queues[terminal])
}

func protectedQueued(q *termQueue) int {
	if q == nil {
		return 0
	}
	n := 0
	for _, it := range q.items {
		if it.holdsRoom() {
			n++
		}
	}
	return n
}

// enqueueMode is how enqueue queues: plain (Enqueue: evicting to make
// room), room (usage: queued only into a free protected slot), tracked
// (TryEnqueueProtected: a free protected slot, an ack).
type enqueueMode int

const (
	enqueuePlain enqueueMode = iota
	enqueueRoom
	enqueueTracked
)

// enqueue queues entries for terminal as mode says. ok: plain, every
// entry still queued after room was made; room and tracked, queued at
// all (false: no free protected slot, nothing queued). last is the last
// id given, ack a tracked entry's.
func (p *Pusher) enqueue(terminal, fidelity, latestKey string, mode enqueueMode, entries []proto.AgentEventEntry) (last uint64, ack chan bool, ok bool, err error) {
	if !proto.ValidNodeLocalTerminal(terminal) {
		return 0, nil, false, fmt.Errorf("agentobs: invalid node-local terminal %q", terminal)
	}
	if fidelity != "" && !proto.ValidFidelity(fidelity) {
		return 0, nil, false, fmt.Errorf("agentobs: invalid fidelity %q", fidelity)
	}
	if latestKey != "" && !proto.ValidEventKey(latestKey) {
		return 0, nil, false, errors.New("agentobs: invalid latest_key")
	}
	if len(entries) == 0 {
		return 0, nil, true, nil
	}

	redacted := make([]proto.AgentEventEntry, len(entries))
	copy(redacted, entries)
	for i := range redacted {
		RedactEvent(&redacted[i])
	}

	p.mu.Lock()
	maxQ := p.cfg.MaxQueuePerTerminal
	if mode != enqueuePlain && maxQ > 0 && protectedQueued(p.queues[terminal])+len(redacted) > maxQ {
		p.mu.Unlock()
		return 0, nil, false, nil
	}
	q := p.queues[terminal]
	if q == nil {
		q = &termQueue{}
		p.queues[terminal] = q
	}
	first := p.nextID + 1
	for i := range redacted {
		e := redacted[i]
		lk := latestKey
		if lk == "" {
			lk = e.SourceEventID
		}
		p.nextID++
		it := queuedItem{id: p.nextID, entry: e, fidelity: fidelity, latestKey: lk, protected: mode != enqueuePlain}
		if mode == enqueueTracked {
			it.ack = make(chan bool, 1)
			ack = it.ack
		}
		q.items = append(q.items, it)
	}
	last = p.nextID
	ok = true
	if maxQ > 0 && len(q.items) > maxQ {
		excess := len(q.items) - maxQ
		// Oldest unprotected events go first (a screen line is only what a
		// viewer sees); a protected one (usage a job's billing waits on, a
		// tracked event) only when protected events alone overflow (plain
		// Enqueue of usage, never the room-checked paths).
		drop := make([]bool, len(q.items))
		left := excess
		for i := 0; i < len(q.items) && left > 0; i++ {
			if !q.items[i].holdsRoom() {
				drop[i] = true
				left--
			}
		}
		for i := 0; i < len(q.items) && left > 0; i++ {
			if !drop[i] {
				drop[i] = true
				left--
			}
		}
		n := 0
		for i, it := range q.items {
			switch {
			case !drop[i]:
				q.items[n] = it // ids stay ascending, which trimUpToLocked relies on
				n++
				continue
			case it.id >= first:
				ok = false // one of these entries: never queued
			}
			switch {
			case !it.holdsRoom() && it.ack == nil:
			case it.id <= q.inFlightLastID:
				q.inFlightEvicted = append(q.inFlightEvicted, it) // its fate is the batch's answer
			default:
				if it.fidelity == UsageFidelity {
					p.lostUsage[terminal]++
				}
				it.resolve(false)
			}
		}
		for i := n; i < len(q.items); i++ {
			q.items[i] = queuedItem{}
		}
		q.items = q.items[:n]
		p.droppedEvents += uint64(excess)
		p.cfg.Logf("agentobs: dropped %d oldest queued event(s) for %s (cap=%d)", excess, terminal, maxQ)
	}
	p.mu.Unlock()
	p.Notify()
	return last, ack, ok, nil
}

// UsageLost is how many usage entries of terminal ever left the queue
// unacknowledged (evicted or refused). A job compares it with the count at
// its start: Pending == 0 alone does not mean its usage was delivered.
func (p *Pusher) UsageLost(terminal string) uint64 {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.lostUsage[terminal]
}

func (p *Pusher) loseUsageLocked(terminal string, items []queuedItem) {
	for _, it := range items {
		if it.fidelity == UsageFidelity {
			p.lostUsage[terminal]++
		}
		it.resolve(false)
	}
}

// QueueCap is the events a terminal's queue holds before the oldest are
// evicted (MaxQueuePerTerminal).
func (p *Pusher) QueueCap() int { return p.cfg.MaxQueuePerTerminal }

// Pending returns how many unsent events are queued for terminal.
func (p *Pusher) Pending(terminal string) int {
	p.mu.Lock()
	defer p.mu.Unlock()
	if q := p.queues[terminal]; q != nil {
		return len(q.items)
	}
	return 0
}

// Run flushes pending batches at FlushInterval and on Notify until ctx ends.
func (p *Pusher) Run(ctx context.Context) {
	t := time.NewTicker(p.cfg.FlushInterval)
	defer t.Stop()
	for {
		p.Pass(ctx)
		select {
		case <-ctx.Done():
			return
		case <-p.wake:
		case <-t.C:
		}
	}
}

// FlushTerminal synchronously flushes all queued events for terminal or stops on ctx.
func (p *Pusher) FlushTerminal(ctx context.Context, terminal string) error {
	for {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		more, err := p.flushOneTerminal(ctx, terminal, true, nil)
		if !more {
			return err
		}
		if err != nil {
			// Retry transient failure swiftly inside bounded flush context.
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(50 * time.Millisecond):
			}
		}
	}
}

// Pass performs one non-blocking flush pass across all due terminal queues.
func (p *Pusher) Pass(ctx context.Context) {
	p.mu.Lock()
	terms := make([]string, 0, len(p.queues))
	now := time.Now()
	for term, q := range p.queues {
		if len(q.items) > 0 && !q.inFlight && !q.waitBeat && !now.Before(q.next) {
			terms = append(terms, term)
		}
	}
	p.mu.Unlock()

	for _, term := range terms {
		if ctx.Err() != nil {
			return
		}
		for {
			more, err := p.flushOneTerminal(ctx, term, false, nil)
			if err != nil || !more || ctx.Err() != nil {
				break
			}
		}
	}
}

func trimUpToLocked(q *termQueue, lastID uint64) int {
	drop := 0
	for drop < len(q.items) && q.items[drop].id <= lastID {
		drop++
	}
	if drop > 0 {
		n := copy(q.items, q.items[drop:])
		for i := n; i < len(q.items); i++ {
			q.items[i] = queuedItem{}
		}
		q.items = q.items[:n]
	}
	return len(q.items)
}

// flushOneTerminal sends one batch of terminal's queue (waiting, when
// force, for one already out). doneLocked (nil: none), checked with p.mu
// held before each batch and after each wait, ends it sending nothing.
func (p *Pusher) flushOneTerminal(ctx context.Context, terminal string, force bool, doneLocked func() bool) (more bool, err error) {
	if p.cfg.Gateway == nil || p.cfg.Signer == nil || len(p.cfg.Primary) != ed25519.PublicKeySize {
		return false, errors.New("agentobs: pusher gateway/signer/primary unconfigured")
	}

	var (
		q    *termQueue
		snap []queuedItem
	)
	for {
		p.mu.Lock()
		if doneLocked != nil && doneLocked() {
			p.mu.Unlock()
			return false, nil
		}
		q = p.queues[terminal]
		if q == nil {
			p.mu.Unlock()
			return false, nil
		}
		// A batch out first (even with nothing left queued: what was
		// evicted from it settles with its answer), then an empty queue.
		if q.inFlight {
			if !force {
				p.mu.Unlock()
				return false, nil
			}
			done := q.inFlightDone
			p.mu.Unlock()
			select {
			case <-done:
			case <-ctx.Done():
				return true, ctx.Err()
			}
			continue
		}
		if len(q.items) == 0 {
			p.mu.Unlock()
			return false, nil
		}
		if !force && (q.waitBeat || time.Now().Before(q.next)) {
			p.mu.Unlock()
			return false, nil
		}
		q.inFlight = true
		doneCh := make(chan struct{})
		q.inFlightDone = doneCh
		snap = make([]queuedItem, len(q.items))
		copy(snap, q.items)
		q.inFlightLastID, q.inFlightEvicted = snap[len(snap)-1].id, nil
		p.mu.Unlock()

		defer func() {
			p.mu.Lock()
			if q.inFlightLastID != 0 {
				// No signed 200 for the batch: usage (and tracked
				// events) evicted from it while it was out were never
				// acknowledged.
				p.loseUsageLocked(terminal, q.inFlightEvicted)
				q.inFlightLastID, q.inFlightEvicted = 0, nil
			}
			q.inFlight = false
			q.inFlightDone = nil
			close(doneCh)
			if len(q.items) == 0 && p.queues[terminal] == q {
				delete(p.queues, terminal)
			}
			p.mu.Unlock()
		}()
		break
	}

	count, body, latestKey, err := buildBoundedBatch(p.cfg.CellID, terminal, snap)
	if err != nil {
		return false, err
	}
	lastSentID := snap[count-1].id

	req, err := p.cfg.Signer.NewRequest(http.MethodPost, proto.AgentEventsPath, body)
	if err != nil {
		p.recordBackoff(terminal, true)
		return true, err
	}
	res, err := p.cfg.Gateway.Do(ctx, req, p.cfg.RequestTimeout, proto.MaxResponseBody)
	if err != nil {
		p.mu.Lock()
		p.telemetry.TransportErrors++
		p.mu.Unlock()
		p.notifyTelemetry()
		p.recordBackoff(terminal, false)
		return true, err
	}
	if res.Truncated {
		p.recordUnsigned(res.Status)
		p.recordBackoff(terminal, false)
		return true, errors.New("agentobs: response truncated; believed nothing")
	}
	if _, err := proto.VerifyResponse(p.cfg.Primary, req.Envelope, res.Status, res.Header, res.Body); err != nil {
		p.recordUnsigned(res.Status)
		p.recordBackoff(terminal, false)
		return true, fmt.Errorf("agentobs: status %d: %w; believed nothing", res.Status, err)
	}

	var ans struct {
		Error string `json:"error"`
	}
	_ = json.Unmarshal(res.Body, &ans)

	switch {
	case res.Status == http.StatusOK:
		if p.cfg.Cursors != nil {
			_ = p.cfg.Cursors.Advance(terminal, TerminalCursor{
				LatestKey: latestKey,
				UpdatedMs: time.Now().UnixMilli(),
			})
		}
		p.mu.Lock()
		// Acknowledged up to lastSentID, the items evicted from the batch
		// while it was out included; ones evicted past it were never sent.
		for _, it := range q.inFlightEvicted {
			if it.id > lastSentID {
				p.loseUsageLocked(terminal, []queuedItem{it})
			} else {
				it.resolve(true)
			}
		}
		q.inFlightLastID, q.inFlightEvicted = 0, nil
		for i := 0; i < len(q.items) && q.items[i].id <= lastSentID; i++ {
			q.items[i].resolve(true)
		}
		remaining := trimUpToLocked(q, lastSentID)
		if p.acked == nil {
			p.acked = map[string]uint64{}
		}
		p.acked[terminal] = max(p.acked[terminal], lastSentID)
		q.failures = 0
		q.next = time.Time{}
		q.waitBeat = false
		p.mu.Unlock()
		return remaining > 0, nil

	case res.Status == http.StatusConflict && ans.Error == "beat_first":
		p.mu.Lock()
		q.waitBeat = true
		p.mu.Unlock()
		p.recordBackoff(terminal, false)
		return false, fmt.Errorf("agentobs: signed refusal %d %s", res.Status, ans.Error)

	case res.Status == http.StatusConflict && ans.Error == "stale_boot":
		p.recordBackoff(terminal, false)
		return false, fmt.Errorf("agentobs: signed refusal %d %s", res.Status, ans.Error)

	case res.Status == http.StatusUnauthorized || res.Status == http.StatusForbidden:
		p.recordBackoff(terminal, false)
		return false, fmt.Errorf("agentobs: signed refusal %d %s", res.Status, ans.Error)

	case res.Status == http.StatusBadRequest || res.Status == http.StatusRequestEntityTooLarge:
		// Poison pill of batch `count`: drop only that unaccepted prefix so subsequent events keep moving.
		p.mu.Lock()
		for i := 0; i < len(q.items) && q.items[i].id <= lastSentID; i++ {
			p.loseUsageLocked(terminal, q.items[i:i+1])
		}
		remaining := trimUpToLocked(q, lastSentID)
		p.mu.Unlock()
		p.cfg.Logf("agentobs: dropped unaccepted %s batch (%d items) on %d %s", terminal, count, res.Status, ans.Error)
		return remaining > 0, fmt.Errorf("agentobs: signed refusal %d %s", res.Status, ans.Error)

	default:
		p.mu.Lock()
		recorded := p.telemetry.RecordTransientHTTP(res.Status)
		p.mu.Unlock()
		if recorded {
			p.notifyTelemetry()
		}
		p.recordBackoff(terminal, false)
		return true, fmt.Errorf("agentobs: signed refusal %d %s", res.Status, ans.Error)
	}
}

func buildBoundedBatch(cellID, terminal string, items []queuedItem) (count int, body []byte, latestKey string, err error) {
	n := len(items)
	if n > MaxBatchEvents {
		n = MaxBatchEvents
	}
	for n >= 1 {
		entries := make([]proto.AgentEventEntry, n)
		fidelity := ""
		lk := ""
		for i := 0; i < n; i++ {
			entries[i] = items[i].entry
			if items[i].fidelity != "" {
				fidelity = items[i].fidelity
			}
			if items[i].latestKey != "" {
				lk = items[i].latestKey
			}
		}
		push := proto.AgentEventsPush{
			V:         1,
			CellID:    cellID,
			Terminal:  terminal,
			Fidelity:  fidelity,
			LatestKey: lk,
			Events:    entries,
		}
		raw, merr := push.Marshal()
		if merr == nil && len(raw) <= MaxBatchBytes {
			return n, raw, lk, nil
		}
		if n == 1 {
			if merr != nil {
				return 0, nil, "", merr
			}
			return 1, raw, lk, nil
		}
		n = n / 2
	}
	return 0, nil, "", errors.New("agentobs: empty batch")
}

func (p *Pusher) recordUnsigned(status int) {
	p.mu.Lock()
	p.telemetry.UnsignedAnswers++
	p.telemetry.RecordTransientHTTP(status)
	p.mu.Unlock()
	p.notifyTelemetry()
}

func (p *Pusher) recordBackoff(terminal string, dropWait bool) {
	p.mu.Lock()
	q := p.queues[terminal]
	if q != nil {
		q.failures++
		d := p.cfg.Backoff.Delay(q.failures-1, nil)
		q.next = time.Now().Add(d)
		if dropWait {
			q.next = time.Now().Add(50 * time.Millisecond)
		}
		p.telemetry.RecordBackoff(d)
	}
	p.mu.Unlock()
	p.notifyTelemetry()
}

func (p *Pusher) notifyTelemetry() {
	if p.cfg.OnTelemetry != nil {
		p.cfg.OnTelemetry()
	}
}
