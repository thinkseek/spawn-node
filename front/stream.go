package front

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/thinkseek/spawn-node/proto"
)

const (
	// StreamRingCapacity is the upstream event ring size (>= 4096 per D3 / Phase 2a).
	StreamRingCapacity = 4096
	// DefaultMaxRingBytes caps retained StreamHub ring buffer memory at 32 MiB (Defense #11).
	DefaultMaxRingBytes int64 = 32 * 1024 * 1024
	// MaxNDJSONLineBytes caps upstream NDJSON lines at 4 MiB.
	MaxNDJSONLineBytes = 4 * 1024 * 1024
	// ClientBufferSize bounds each SSE subscriber channel before slow-consumer drop.
	ClientBufferSize = 256
	// MaxSubscriberQueueBytes caps queued bytes per SSE subscriber (16 MiB).
	MaxSubscriberQueueBytes int64 = 16 * 1024 * 1024
	// MaxHubQueuedBytes caps aggregate queued bytes across all SSE subscribers (64 MiB).
	MaxHubQueuedBytes int64 = 64 * 1024 * 1024
	// MaxStreamSubscribers caps concurrent SSE subscribers per StreamHub.
	MaxStreamSubscribers = 1024
	// SSEWriteTimeout bounds each SSE write so a stalled client cannot hang the handler.
	SSEWriteTimeout = 15 * time.Second
	// SSEProbeInterval triggers periodic comment probes to detect closed clients quickly.
	SSEProbeInterval = 500 * time.Millisecond
)

// streamHealthyOpenThreshold is how long an upstream connection must stay
// open (without delivering an event) before it counts as healthy for backoff.
var streamHealthyOpenThreshold = 5 * time.Second

type upstreamMsg struct {
	Type            string          `json:"type"`
	ID              uint64          `json:"id,omitempty"`
	AgentID         string          `json:"agent_id,omitempty"`
	SessionID       string          `json:"session_id,omitempty"`
	ExecutionID     *string         `json:"execution_id,omitempty"`
	Source          string          `json:"source,omitempty"`
	EventName       string          `json:"event_name,omitempty"`
	Detail          json.RawMessage `json:"detail,omitempty"`
	RecordedAtMs    int64           `json:"recorded_at_ms,omitempty"`
	LatestID        uint64          `json:"latest_id,omitempty"`
	Replayed        int             `json:"replayed,omitempty"`
	Reason          string          `json:"reason,omitempty"`
	AfterID         *uint64         `json:"after_id,omitempty"`
	hasLatestID     bool
	hasRecordedAtMs bool
}

func (m *upstreamMsg) UnmarshalJSON(data []byte) error {
	type rawUpstreamMsg struct {
		Type         string          `json:"type"`
		ID           uint64          `json:"id,omitempty"`
		AgentID      string          `json:"agent_id,omitempty"`
		SessionID    string          `json:"session_id,omitempty"`
		ExecutionID  *string         `json:"execution_id,omitempty"`
		Source       string          `json:"source,omitempty"`
		EventName    string          `json:"event_name,omitempty"`
		Detail       json.RawMessage `json:"detail,omitempty"`
		RecordedAtMs *int64          `json:"recorded_at_ms,omitempty"`
		LatestID     *uint64         `json:"latest_id,omitempty"`
		Replayed     int             `json:"replayed,omitempty"`
		Reason       string          `json:"reason,omitempty"`
		AfterID      *uint64         `json:"after_id,omitempty"`
	}
	var r rawUpstreamMsg
	if err := json.Unmarshal(data, &r); err != nil {
		return err
	}
	m.Type = r.Type
	m.ID = r.ID
	m.AgentID = r.AgentID
	m.SessionID = r.SessionID
	m.ExecutionID = r.ExecutionID
	m.Source = r.Source
	m.EventName = r.EventName
	m.Detail = r.Detail
	m.Replayed = r.Replayed
	m.Reason = r.Reason
	m.AfterID = r.AfterID
	if r.LatestID != nil {
		m.LatestID = *r.LatestID
		m.hasLatestID = true
	}
	if r.RecordedAtMs != nil {
		m.RecordedAtMs = *r.RecordedAtMs
		m.hasRecordedAtMs = true
	}
	return nil
}

// RingEvent stores one upstream event rendered for SSE fan-out.
type RingEvent struct {
	ID           uint64
	RecordedAtMs int64
	EventName    string
	WireBytes    []byte
}

type sseSubscriber struct {
	ch          chan []byte
	closed      bool
	minID       uint64
	queuedBytes atomic.Int64
}

// StreamHub fans out upstream `GET /ipc/v1/events` NDJSON events over an
// `atomic` L4-invalidating `>= 4096` ring buffer to downstream `GET /api/stream` SSE clients.
type StreamHub struct {
	client *http.Client
	cache  *Cache

	mu            sync.Mutex
	ring          []RingEvent
	ringStart     int
	ringCount     int
	ringBytes     int64
	maxRingBytes  int64
	ringBaseID    uint64
	lastRingID    uint64
	tailTruncated bool
	totalEvents   uint64
	readySeen     bool
	readyNotify   chan struct{}
	latestID      uint64 // downstream high-water mark (includes announced ready latest_id)
	cursorID      uint64 // upstream consumed reconnect cursor
	cursorTsMs    int64
	lastRecorded  int64
	subscribers   map[*sseSubscriber]struct{}
	closed        bool
	droppedEvents uint64
	shutdownCh    chan struct{}
	shutdownOnce  sync.Once

	maxSubBytes       int64
	maxHubQueuedBytes int64
	queuedBytes       int64 // aggregate queued subscriber bytes, guarded by mu
	maxSubscribers    int
	writeTimeout      time.Duration
}

// NewStreamHub creates a StreamHub backed by an empty ring of capacity >= StreamRingCapacity
// and the default 32 MiB memory byte cap.
func NewStreamHub(transport *http.Transport, cache *Cache) *StreamHub {
	return NewStreamHubWithMaxBytes(transport, cache, DefaultMaxRingBytes)
}

// NewStreamHubWithMaxBytes creates a StreamHub with configurable ring byte budget
// (defaulting to DefaultMaxRingBytes when <= 0).
func NewStreamHubWithMaxBytes(transport *http.Transport, cache *Cache, maxRingBytes int64) *StreamHub {
	if maxRingBytes <= 0 {
		maxRingBytes = DefaultMaxRingBytes
	}
	var client *http.Client
	if transport != nil {
		client = &http.Client{Transport: transport}
	}
	return &StreamHub{
		client:            client,
		cache:             cache,
		ring:              make([]RingEvent, StreamRingCapacity),
		maxRingBytes:      maxRingBytes,
		maxSubBytes:       MaxSubscriberQueueBytes,
		maxHubQueuedBytes: MaxHubQueuedBytes,
		maxSubscribers:    MaxStreamSubscribers,
		writeTimeout:      SSEWriteTimeout,
		readyNotify:       make(chan struct{}),
		subscribers:       make(map[*sseSubscriber]struct{}),
		shutdownCh:        make(chan struct{}),
	}
}

// DroppedEvents returns the count of upstream events dropped for unsafe
// control characters in their event name.
func (h *StreamHub) DroppedEvents() uint64 {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.droppedEvents
}

// QueuedBytes returns the aggregate bytes currently queued across all SSE subscribers.
func (h *StreamHub) QueuedBytes() int64 {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.queuedBytes
}

func ringEventBytes(ev RingEvent) int64 {
	return int64(len(ev.WireBytes) + len(ev.EventName))
}

// MaxRingBytes returns the configured byte cap for the stream ring buffer.
func (h *StreamHub) MaxRingBytes() int64 { return h.maxRingBytes }

// RingBytes returns the aggregate bytes currently retained in the stream ring buffer.
func (h *StreamHub) RingBytes() int64 {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.ringBytes
}

// RingLen returns the number of events currently retained in the stream ring buffer.
func (h *StreamHub) RingLen() int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.ringCount
}

func (h *StreamHub) clearRingLocked() {
	for i := 0; i < h.ringCount; i++ {
		idx := (h.ringStart + i) % len(h.ring)
		h.ring[idx] = RingEvent{}
	}
	h.ringStart = 0
	h.ringCount = 0
	h.ringBytes = 0
}

// Run subscribes upstream to `/ipc/v1/events` until ctx is canceled.
func (h *StreamHub) Run(ctx context.Context) {
	backoff := 200 * time.Millisecond
	startedOnce := false
	for {
		if ctx.Err() != nil {
			h.shutdownSubscribers()
			return
		}
		reqURL := "http://spawn-core/ipc/v1/events?tail=500"
		h.mu.Lock()
		if startedOnce && h.cursorID > 0 {
			reqURL = fmt.Sprintf("http://spawn-core/ipc/v1/events?after=%d&after_ts=%d", h.cursorID, h.cursorTsMs)
		}
		h.mu.Unlock()

		healthy, _ := h.consumeOnce(ctx, reqURL)
		if ctx.Err() != nil {
			h.shutdownSubscribers()
			return
		}
		if healthy {
			startedOnce = true
			backoff = 200 * time.Millisecond
		} else {
			backoff *= 2
			if backoff > 5*time.Second {
				backoff = 5 * time.Second
			}
		}

		timer := time.NewTimer(backoff)
		select {
		case <-ctx.Done():
			timer.Stop()
			h.shutdownSubscribers()
			return
		case <-timer.C:
		}
	}
}

func (h *StreamHub) consumeOnce(ctx context.Context, reqURL string) (bool, error) {
	if h.client == nil {
		return false, errors.New("front: nil IPC HTTP client")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, reqURL, nil)
	if err != nil {
		return false, err
	}
	resp, err := h.client.Do(req)
	if err != nil {
		return false, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return false, fmt.Errorf("front: upstream /ipc/v1/events status %d", resp.StatusCode)
	}

	openedAt := time.Now()
	delivered := false
	healthy := func() bool {
		return delivered || time.Since(openedAt) >= streamHealthyOpenThreshold
	}
	reader := bufio.NewReaderSize(resp.Body, 64*1024)
	for {
		line, readErr := readNDJSONLine(reader, MaxNDJSONLineBytes)
		if len(line) > 0 {
			var msg upstreamMsg
			if err := json.Unmarshal(line, &msg); err != nil {
				return healthy(), err
			}
			h.IngestMessage(msg)
			delivered = true
		}
		if readErr != nil {
			return healthy(), readErr
		}
	}
}

func readNDJSONLine(r *bufio.Reader, maxBytes int) ([]byte, error) {
	var line []byte
	for {
		frag, err := r.ReadSlice('\n')
		line = append(line, frag...)
		if len(line) > maxBytes {
			return nil, fmt.Errorf("front: NDJSON line exceeded %d bytes", maxBytes)
		}
		if !errors.Is(err, bufio.ErrBufferFull) {
			trimmed := bytes.TrimSpace(line)
			if len(trimmed) == 0 {
				return nil, err
			}
			return trimmed, err
		}
	}
}

// IngestMessage processes one decoded `/ipc/v1/events` message (exposed for deterministic tests).
// Note: rollback sequence skips (`next.ID > prev.ID + 1`) are normal PostgreSQL transaction aborts
// and never trigger resync; only `recorded_at_ms` regression or upstream `resync` resets cursor state.
func (h *StreamHub) IngestMessage(msg upstreamMsg) {
	switch msg.Type {
	case "ready":
		h.mu.Lock()
		wasReady := h.readySeen
		h.readySeen = true
		// Advance downstream high-water mark so valid subscribers at latest_id
		// are accepted during startup replay, while keeping cursorID/cursorTsMs
		// anchored to consumed events so reconnects never skip unconsumed replay.
		if msg.LatestID > h.latestID {
			h.latestID = msg.LatestID
		}
		if h.cursorID == 0 {
			if msg.Replayed == 0 {
				h.ringBaseID = msg.LatestID
				h.cursorID = msg.LatestID
				if msg.RecordedAtMs > h.cursorTsMs {
					h.cursorTsMs = msg.RecordedAtMs
				}
			} else if msg.Replayed >= 500 {
				h.tailTruncated = true
			}
		}
		h.mu.Unlock()
		if !wasReady {
			close(h.readyNotify)
		}

	case "hb":
		// Keepalive only: never advance the reconnect cursor past events that
		// have actually been consumed (event, resync, or empty-replay ready).

	case "event":
		if hasEventNameControlChar(msg.EventName) {
			h.mu.Lock()
			if msg.ID > h.latestID {
				h.latestID = msg.ID
			}
			if msg.ID >= h.cursorID {
				h.cursorID = msg.ID
				h.cursorTsMs = msg.RecordedAtMs
			}
			if msg.RecordedAtMs > h.lastRecorded {
				h.lastRecorded = msg.RecordedAtMs
			}
			h.droppedEvents++
			h.mu.Unlock()
			return
		}
		if !proto.ValidEventName(msg.EventName) {
			msg.EventName = "message"
		}
		if h.cache != nil {
			h.cache.Invalidate()
		}
		wire := formatSSEEvent(msg)
		ev := RingEvent{
			ID:           msg.ID,
			RecordedAtMs: msg.RecordedAtMs,
			EventName:    msg.EventName,
			WireBytes:    wire,
		}
		var resyncBytes []byte

		h.mu.Lock()
		if h.lastRecorded > 0 && msg.RecordedAtMs < h.lastRecorded {
			// True stream reset (timestamp went backward): clear ring and broadcast resync.
			resyncBytes = formatSSEResync("stream_reset", int64(h.latestID), int64(msg.ID))
			h.clearRingLocked()
			if msg.ID > 0 {
				h.ringBaseID = msg.ID - 1
			} else {
				h.ringBaseID = 0
			}
			h.lastRingID = 0
			h.tailTruncated = false
			h.latestID = msg.ID
			h.lastRecorded = msg.RecordedAtMs
		} else if h.ringCount > 0 && msg.ID <= h.lastRingID {
			h.mu.Unlock()
			return
		}
		h.pushRingLocked(ev)
		h.lastRingID = msg.ID
		h.cursorID = msg.ID
		h.cursorTsMs = msg.RecordedAtMs
		if msg.ID > h.latestID {
			h.latestID = msg.ID
		}
		if msg.RecordedAtMs > h.lastRecorded {
			h.lastRecorded = msg.RecordedAtMs
		}
		for sub := range h.subscribers {
			if sub.closed {
				continue
			}
			if resyncBytes != nil {
				sub.minID = 0
				switch h.trySendLocked(sub, resyncBytes) {
				case sendDropped:
					h.dropSubscriberLocked(sub)
					continue
				case sendDeferred:
					continue
				}
			} else if sub.minID > 0 && msg.ID <= sub.minID {
				continue
			}
			switch h.trySendLocked(sub, wire) {
			case sendOK:
				sub.minID = msg.ID
			case sendDropped:
				h.dropSubscriberLocked(sub)
			case sendDeferred:
				// No consumer could be evicted to make hub room: skip this
				// event for sub without closing an innocent subscriber.
			}
		}
		h.mu.Unlock()

	case "resync":
		if h.cache != nil {
			h.cache.Invalidate()
		}
		afterID := int64(0)
		if msg.AfterID != nil {
			afterID = int64(*msg.AfterID)
		}
		latest := int64(-1)
		if msg.hasLatestID || msg.LatestID > 0 {
			latest = int64(msg.LatestID)
		}
		reason := msg.Reason
		if reason == "" {
			reason = "stream_reset"
		}
		wire := formatSSEResync(reason, afterID, latest)

		h.mu.Lock()
		h.clearRingLocked()
		h.tailTruncated = false
		if msg.hasLatestID || msg.LatestID > 0 {
			h.ringBaseID = msg.LatestID
			h.lastRingID = msg.LatestID
			h.latestID = msg.LatestID
			h.cursorID = msg.LatestID
		} else {
			h.ringBaseID = 0
			h.lastRingID = 0
		}
		if msg.hasRecordedAtMs || msg.RecordedAtMs > 0 {
			h.cursorTsMs = msg.RecordedAtMs
			h.lastRecorded = msg.RecordedAtMs
		} else if msg.hasLatestID && msg.LatestID == 0 {
			h.cursorTsMs = 0
			h.lastRecorded = 0
		}
		var resetMinID uint64
		if msg.hasLatestID || msg.LatestID > 0 {
			resetMinID = msg.LatestID
		}
		for sub := range h.subscribers {
			if sub.closed {
				continue
			}
			sub.minID = resetMinID
			if h.trySendLocked(sub, wire) == sendDropped {
				h.dropSubscriberLocked(sub)
			}
		}
		h.mu.Unlock()
	}
}

// sendOutcome distinguishes a per-subscriber failure (drop this
// subscriber) from hub-wide budget exhaustion (skip without blaming an
// innocent subscriber).
type sendOutcome int

const (
	sendOK sendOutcome = iota
	sendDropped
	sendDeferred
)

// trySendLocked enqueues data without blocking while enforcing the
// per-subscriber channel capacity, the per-subscriber byte budget and the
// hub-wide aggregate queued-bytes budget. When the hub-wide budget is
// exhausted it evicts the subscriber(s) holding the largest queuedBytes
// (the actual memory consumers); never closing an innocent healthy
// subscriber solely because another slow subscriber exhausted the cap.
// sendDeferred means no consumer could be evicted to make room. Caller
// holds h.mu.
func (h *StreamHub) trySendLocked(sub *sseSubscriber, data []byte) sendOutcome {
	limit := h.maxSubBytes
	if limit <= 0 {
		limit = MaxSubscriberQueueBytes
	}
	hubLimit := h.maxHubQueuedBytes
	if hubLimit <= 0 {
		hubLimit = MaxHubQueuedBytes
	}
	n := int64(len(data))
	if sub.closed || sub.queuedBytes.Load()+n > limit {
		return sendDropped
	}
	if h.queuedBytes+n > hubLimit {
		h.evictForHubBudgetLocked(sub, n, hubLimit)
		if sub.closed {
			return sendDropped
		}
		if h.queuedBytes+n > hubLimit {
			return sendDeferred
		}
	}
	select {
	case sub.ch <- data:
		sub.queuedBytes.Add(n)
		h.queuedBytes += n
		return sendOK
	default:
		return sendDropped
	}
}

// evictForHubBudgetLocked drops subscribers holding queued bytes, largest
// first, until need more bytes fit under hubLimit. On a tie a consumer
// other than current is preferred, so the subscriber being sent to is
// dropped only when it is itself the (or a tied) largest consumer or no
// other consumer holds any bytes. Caller holds h.mu.
func (h *StreamHub) evictForHubBudgetLocked(current *sseSubscriber, need, hubLimit int64) {
	for h.queuedBytes+need > hubLimit {
		var victim *sseSubscriber
		var most int64
		for s := range h.subscribers {
			if s.closed {
				continue
			}
			q := s.queuedBytes.Load()
			if q <= 0 {
				continue
			}
			if victim == nil || q > most || (q == most && s != current) {
				victim, most = s, q
			}
		}
		if victim == nil {
			return
		}
		h.dropSubscriberLocked(victim)
	}
}

// dropSubscriberLocked closes and removes sub, releasing all bytes it still
// accounted to the hub-wide queue. Caller holds h.mu.
func (h *StreamHub) dropSubscriberLocked(sub *sseSubscriber) {
	if !sub.closed {
		sub.closed = true
		close(sub.ch)
	}
	if q := sub.queuedBytes.Swap(0); q > 0 {
		h.queuedBytes -= q
		if h.queuedBytes < 0 {
			h.queuedBytes = 0
		}
	}
	delete(h.subscribers, sub)
}

func (h *StreamHub) pushRingLocked(ev RingEvent) {
	evBytes := ringEventBytes(ev)
	if h.ringCount == len(h.ring) {
		evicted := h.ring[h.ringStart]
		h.ringBytes -= ringEventBytes(evicted)
		h.ring[h.ringStart] = RingEvent{}
		h.ringStart = (h.ringStart + 1) % len(h.ring)
		h.ringCount--
		h.ringBaseID = evicted.ID
		h.tailTruncated = true
	}
	idx := (h.ringStart + h.ringCount) % len(h.ring)
	h.ring[idx] = ev
	h.ringCount++
	h.ringBytes += evBytes
	for h.ringCount > 0 && h.ringBytes > h.maxRingBytes {
		evicted := h.ring[h.ringStart]
		h.ringBytes -= ringEventBytes(evicted)
		h.ring[h.ringStart] = RingEvent{}
		h.ringStart = (h.ringStart + 1) % len(h.ring)
		h.ringCount--
		h.ringBaseID = evicted.ID
		h.tailTruncated = true
	}
	if h.ringBytes < 0 {
		h.ringBytes = 0
	}
	h.totalEvents++
}

// Shutdown signals active SSE subscribers that the server is draining and closes
// their channels so HTTP graceful shutdown completes without waiting indefinitely.
func (h *StreamHub) Shutdown() {
	if h.shutdownCh != nil {
		h.shutdownOnce.Do(func() {
			close(h.shutdownCh)
		})
	}
	h.shutdownSubscribers()
}

func (h *StreamHub) isShutdown() bool {
	if h.shutdownCh == nil {
		return false
	}
	select {
	case <-h.shutdownCh:
		return true
	default:
		return false
	}
}

func (h *StreamHub) shutdownSubscribers() {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.closed {
		return
	}
	h.closed = true
	for sub := range h.subscribers {
		h.dropSubscriberLocked(sub)
	}
}

// WaitReady waits briefly for initial upstream ready event (used at cold startup).
func (h *StreamHub) WaitReady(timeout time.Duration) {
	h.WaitReadyContext(context.Background(), timeout)
}

// WaitReadyContext waits briefly for initial upstream ready event, returning early
// if ctx is canceled or the hub begins shutting down.
func (h *StreamHub) WaitReadyContext(ctx context.Context, timeout time.Duration) {
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case <-h.readyNotify:
	case <-h.shutdownCh:
	case <-ctx.Done():
	case <-timer.C:
	}
}

// ServeSSE serves `GET /api/stream` with Last-Event-ID / ?after= catch-up and bounded fan-out.
func (h *StreamHub) ServeSSE(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET")
		writeJSONError(w, http.StatusMethodNotAllowed, "method_not_allowed", "method not allowed: this path takes GET only")
		return
	}
	cursor, hasCursor, err := parseSSECursor(r.Header.Get("Last-Event-ID"), r.URL.RawQuery)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}

	h.WaitReadyContext(r.Context(), 1500*time.Millisecond)
	if h.isShutdown() {
		writeJSONError(w, http.StatusServiceUnavailable, "unavailable", "stream hub closed")
		return
	}

	replay, resyncReason, latestSnapshot, sub, aerr := h.attachSubscriberChecked(cursor, hasCursor)
	if aerr != nil {
		writeJSONError(w, http.StatusServiceUnavailable, "unavailable", aerr.Error())
		return
	}
	defer h.detachSubscriber(sub)

	flusher, _ := w.(http.Flusher)
	rc := http.NewResponseController(w)
	writeTimeout := h.writeTimeout
	if writeTimeout <= 0 {
		writeTimeout = SSEWriteTimeout
	}
	writeBytes := func(p []byte) error {
		_ = rc.SetWriteDeadline(time.Now().Add(writeTimeout))
		_, werr := w.Write(p)
		return werr
	}
	writeString := func(s string) error { return writeBytes([]byte(s)) }

	_ = rc.SetWriteDeadline(time.Now().Add(writeTimeout))
	w.Header().Set("Content-Type", "text/event-stream; charset=utf-8")
	w.Header().Set("Cache-Control", "no-cache, no-store")
	w.WriteHeader(http.StatusOK)

	if err := writeString("retry: 3000\n\n"); err != nil {
		return
	}
	lastID := cursor
	if resyncReason != "" {
		if err := writeBytes(formatSSEResync(resyncReason, cursor, int64(latestSnapshot))); err != nil {
			return
		}
	} else {
		for _, frame := range replay {
			if err := writeBytes(frame.WireBytes); err != nil {
				return
			}
			lastID = int64(frame.ID)
			if flusher != nil {
				flusher.Flush()
			}
			h.releaseSubQueued(sub, int64(len(frame.WireBytes)))
		}
	}
	readyJSON, _ := json.Marshal(map[string]any{
		"latest_event_id": latestSnapshot,
		"replayed":        len(replay),
	})
	if err := writeString(fmt.Sprintf("event: ready\ndata: %s\n\n", readyJSON)); err != nil {
		return
	}
	if flusher != nil {
		flusher.Flush()
	}

	ticker := time.NewTicker(SSEProbeInterval)
	defer ticker.Stop()
	for {
		select {
		case <-r.Context().Done():
			return
		case <-h.shutdownCh:
			_ = writeBytes(formatSSEResync("server_shutdown", lastID, -1))
			if flusher != nil {
				flusher.Flush()
			}
			return
		case msg, ok := <-sub.ch:
			if !ok {
				reason := "slow_consumer"
				if h.isShutdown() {
					reason = "server_shutdown"
				}
				// Slow consumer dropped by publisher, or server shutdown: emit resync frame best-effort before closing.
				_ = writeBytes(formatSSEResync(reason, lastID, -1))
				if flusher != nil {
					flusher.Flush()
				}
				return
			}
			if err := writeBytes(msg); err != nil {
				return
			}
			if id, ok := sseFrameEventID(msg); ok {
				lastID = id
			}
			if flusher != nil {
				flusher.Flush()
			}
			h.releaseSubQueued(sub, int64(len(msg)))
		case <-ticker.C:
			if err := writeString(":\n\n"); err != nil {
				return
			}
			if flusher != nil {
				flusher.Flush()
			}
		}
	}
}

var (
	errStreamClosed     = errors.New("stream hub closed")
	errStreamAtCapacity = errors.New("stream subscriber limit reached")
)

func (h *StreamHub) attachSubscriberChecked(cursor int64, hasCursor bool) ([]RingEvent, string, uint64, *sseSubscriber, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.closed {
		return nil, "", 0, nil, errStreamClosed
	}
	limit := h.maxSubscribers
	if limit <= 0 {
		limit = MaxStreamSubscribers
	}
	if len(h.subscribers) >= limit {
		return nil, "", 0, nil, errStreamAtCapacity
	}
	sub := &sseSubscriber{ch: make(chan []byte, ClientBufferSize), minID: h.latestID}
	h.subscribers[sub] = struct{}{}

	if !hasCursor {
		return nil, "", h.latestID, sub, nil
	}
	if cursor < 0 {
		return nil, "bad_request", h.latestID, sub, nil
	}
	c := uint64(cursor)
	if c > h.latestID {
		return nil, "cursor_ahead", h.latestID, sub, nil
	}
	if c == h.latestID {
		return nil, "", h.latestID, sub, nil
	}
	if h.ringCount == 0 {
		if c < h.ringBaseID || (h.tailTruncated && c < h.latestID) {
			return nil, "behind", h.latestID, sub, nil
		}
		sub.minID = c
		return nil, "", h.latestID, sub, nil
	}

	oldest := h.ring[h.ringStart]
	evicted := h.totalEvents > uint64(h.ringCount)
	if evicted && c < h.ringBaseID {
		return nil, "behind", h.latestID, sub, nil
	}
	if h.tailTruncated && c < oldest.ID {
		return nil, "behind", h.latestID, sub, nil
	}
	if !h.tailTruncated && h.ringBaseID > 0 && c < h.ringBaseID {
		return nil, "behind", h.latestID, sub, nil
	}

	sub.minID = c
	var out []RingEvent
	var replayBytes int64
	for i := 0; i < h.ringCount; i++ {
		ev := h.ring[(h.ringStart+i)%len(h.ring)]
		if ev.ID > c {
			out = append(out, ev)
			replayBytes += int64(len(ev.WireBytes))
			sub.minID = ev.ID
		}
	}
	if replayBytes > 0 {
		subLimit := h.maxSubBytes
		if subLimit <= 0 {
			subLimit = MaxSubscriberQueueBytes
		}
		hubLimit := h.maxHubQueuedBytes
		if hubLimit <= 0 {
			hubLimit = MaxHubQueuedBytes
		}
		if replayBytes > subLimit || replayBytes > hubLimit {
			sub.minID = h.latestID
			return nil, "behind", h.latestID, sub, nil
		}
		if h.queuedBytes+replayBytes > hubLimit {
			h.evictForHubBudgetLocked(sub, replayBytes, hubLimit)
			if h.queuedBytes+replayBytes > hubLimit {
				sub.minID = h.latestID
				return nil, "behind", h.latestID, sub, nil
			}
		}
		sub.queuedBytes.Add(replayBytes)
		h.queuedBytes += replayBytes
	}
	return out, "", h.latestID, sub, nil
}

func (h *StreamHub) detachSubscriber(sub *sseSubscriber) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.dropSubscriberLocked(sub)
}

// releaseSubQueued decrements both the per-subscriber and hub-wide queued
// byte counters when a subscriber dequeues one frame. It is a no-op when the
// subscriber was already dropped and its remaining bytes released.
func (h *StreamHub) releaseSubQueued(sub *sseSubscriber, n int64) {
	if n <= 0 {
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if cur := sub.queuedBytes.Load(); cur >= n {
		sub.queuedBytes.Add(-n)
		h.queuedBytes -= n
		if h.queuedBytes < 0 {
			h.queuedBytes = 0
		}
	}
}

func parseSSECursor(lastEventID, rawQuery string) (int64, bool, error) {
	if lastEventID != "" {
		n, err := strconv.ParseInt(strings.TrimSpace(lastEventID), 10, 64)
		if err != nil || n < 0 {
			return 0, false, fmt.Errorf("bad request: invalid Last-Event-ID %q", lastEventID)
		}
		return n, true, nil
	}
	var afterVal *string
	var afterEventVal *string
	for _, pair := range strings.Split(rawQuery, "&") {
		if pair == "" {
			continue
		}
		k, v, ok := strings.Cut(pair, "=")
		if !ok {
			if k == "after" || k == "after_event_id" {
				return 0, false, fmt.Errorf("bad request: missing value for %s", k)
			}
			continue
		}
		switch k {
		case "after":
			val := v
			afterVal = &val
		case "after_event_id":
			val := v
			afterEventVal = &val
		}
	}
	if afterVal != nil && afterEventVal != nil {
		return 0, false, errors.New("bad request: specify either after or after_event_id, not both")
	}
	chosen := afterVal
	if chosen == nil {
		chosen = afterEventVal
	}
	if chosen == nil {
		return 0, false, nil
	}
	n, err := strconv.ParseInt(*chosen, 10, 64)
	if err != nil || n < 0 {
		return 0, false, fmt.Errorf("bad request: invalid stream cursor %q", *chosen)
	}
	return n, true, nil
}

func hasEventNameControlChar(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] == 0x7f {
			return true
		}
	}
	return false
}

func formatSSEEvent(msg upstreamMsg) []byte {
	detail := msg.Detail
	if len(detail) == 0 {
		detail = json.RawMessage("null")
	}
	eventName := msg.EventName
	if !proto.ValidEventName(eventName) {
		eventName = "message"
	}
	payload, _ := json.Marshal(map[string]any{
		"id":             msg.ID,
		"agent_id":       msg.AgentID,
		"session_id":     msg.SessionID,
		"execution_id":   msg.ExecutionID,
		"source":         msg.Source,
		"event_name":     msg.EventName,
		"detail":         detail,
		"recorded_at_ms": msg.RecordedAtMs,
	})
	return []byte(fmt.Sprintf("id: %d\nevent: %s\ndata: %s\n\n", msg.ID, eventName, payload))
}

// sseFrameEventID returns the event id of a formatted SSE event frame.
func sseFrameEventID(frame []byte) (int64, bool) {
	if !bytes.HasPrefix(frame, []byte("id: ")) {
		return 0, false
	}
	rest := frame[4:]
	if i := bytes.IndexByte(rest, '\n'); i >= 0 {
		rest = rest[:i]
	}
	n, err := strconv.ParseInt(string(rest), 10, 64)
	if err != nil || n < 0 {
		return 0, false
	}
	return n, true
}

func formatSSEResync(reason string, afterEventID, latestEventID int64) []byte {
	var latestVal any
	if latestEventID >= 0 {
		latestVal = latestEventID
	}
	payload, _ := json.Marshal(map[string]any{
		"reason":          reason,
		"after_event_id":  afterEventID,
		"latest_event_id": latestVal,
	})
	return []byte(fmt.Sprintf("event: resync\ndata: %s\n\n", payload))
}
