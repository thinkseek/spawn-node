package front

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestStreamHubSubscriberQueueByteCap(t *testing.T) {
	hub := NewStreamHub(nil, nil)
	msg := func(id uint64) upstreamMsg {
		return upstreamMsg{
			Type: "event", ID: id, EventName: "e",
			Detail: json.RawMessage(`{"pad":"x"}`), RecordedAtMs: 1010,
		}
	}
	frameLen := int64(len(formatSSEEvent(msg(1))))
	if frameLen == 0 {
		t.Fatal("empty formatted frame")
	}
	hub.maxSubBytes = frameLen // exactly one frame fits
	sub := &sseSubscriber{ch: make(chan []byte, 8)}
	hub.mu.Lock()
	hub.subscribers[sub] = struct{}{}
	hub.mu.Unlock()

	hub.IngestMessage(msg(1))
	if got := sub.queuedBytes.Load(); got != frameLen {
		t.Fatalf("queued bytes after first frame = %d, want %d", got, frameLen)
	}
	hub.mu.Lock()
	_, present := hub.subscribers[sub]
	hub.mu.Unlock()
	if !present {
		t.Fatal("subscriber dropped before byte cap exceeded")
	}

	hub.IngestMessage(msg(2))
	hub.mu.Lock()
	_, present = hub.subscribers[sub]
	hub.mu.Unlock()
	if present {
		t.Fatal("subscriber with queued bytes over cap was not dropped")
	}
	if f, ok := <-sub.ch; !ok || len(f) == 0 {
		t.Fatalf("buffered first frame missing: ok=%v len=%d", ok, len(f))
	}
	if _, ok := <-sub.ch; ok {
		t.Fatal("subscriber channel not closed after byte-cap drop")
	}
}

// Audit 62 P2-5: the hub-wide queued-bytes budget caps aggregate subscriber
// memory, drops slow subscribers cleanly on exhaustion, and releases budget
// on dequeue and disconnect.
func TestStreamHubGlobalQueuedBytesBudget(t *testing.T) {
	hub := NewStreamHub(nil, nil)
	msg := func(id uint64, rec int64) upstreamMsg {
		return upstreamMsg{
			Type: "event", ID: id, EventName: "e",
			Detail: json.RawMessage(`{"pad":"x"}`), RecordedAtMs: rec,
		}
	}
	frameLen := int64(len(formatSSEEvent(msg(1, 1010))))
	if frameLen == 0 {
		t.Fatal("empty formatted frame")
	}
	hub.IngestMessage(upstreamMsg{Type: "ready", LatestID: 0, RecordedAtMs: 1000})
	hub.maxHubQueuedBytes = frameLen // only one frame across the whole hub
	sub := &sseSubscriber{ch: make(chan []byte, 8)}
	hub.mu.Lock()
	hub.subscribers[sub] = struct{}{}
	hub.mu.Unlock()

	hub.IngestMessage(msg(1, 1010))
	if got := hub.QueuedBytes(); got != frameLen {
		t.Fatalf("hub queued bytes = %d, want %d", got, frameLen)
	}
	// A second frame exceeds the hub-wide cap and drops the subscriber.
	hub.IngestMessage(msg(2, 1020))
	hub.mu.Lock()
	_, present := hub.subscribers[sub]
	hub.mu.Unlock()
	if present {
		t.Fatal("subscriber over hub-wide byte budget was not dropped")
	}
	if got := hub.QueuedBytes(); got != 0 {
		t.Fatalf("hub queued bytes after drop = %d, want 0", got)
	}

	// Dequeue releases the budget for an attached subscriber.
	sub2 := &sseSubscriber{ch: make(chan []byte, 8)}
	hub.mu.Lock()
	hub.subscribers[sub2] = struct{}{}
	hub.mu.Unlock()
	hub.IngestMessage(msg(3, 1030))
	if got := hub.QueuedBytes(); got != frameLen {
		t.Fatalf("hub queued bytes after second attach = %d, want %d", got, frameLen)
	}
	select {
	case gotMsg := <-sub2.ch:
		hub.releaseSubQueued(sub2, int64(len(gotMsg)))
	default:
		t.Fatal("expected queued frame for sub2")
	}
	if got := hub.QueuedBytes(); got != 0 {
		t.Fatalf("hub queued bytes after dequeue = %d, want 0", got)
	}
	hub.IngestMessage(msg(4, 1040))
	if got := hub.QueuedBytes(); got != frameLen {
		t.Fatalf("hub queued bytes after release/re-enqueue = %d, want %d", got, frameLen)
	}
	hub.detachSubscriber(sub2)
	if got := hub.QueuedBytes(); got != 0 {
		t.Fatalf("hub queued bytes after detach = %d, want 0", got)
	}
}

// Audit 76 P2-2: hub-wide queued-bytes exhaustion must evict the heavy
// subscriber holding queued bytes, never an innocent healthy 0-byte
// subscriber that happens to be visited first in map iteration.
func TestStreamHubHubBudgetEvictsHeavyConsumerNotHealthySubscriber(t *testing.T) {
	hub := NewStreamHub(nil, nil)
	msg := func(id uint64, rec int64) upstreamMsg {
		return upstreamMsg{
			Type: "event", ID: id, EventName: "e",
			Detail: json.RawMessage(`{"pad":"x"}`), RecordedAtMs: rec,
		}
	}
	hub.IngestMessage(upstreamMsg{Type: "ready", LatestID: 0, RecordedAtMs: 1000})
	frameLen := int64(len(formatSSEEvent(msg(1, 1010))))
	if frameLen == 0 {
		t.Fatal("empty formatted frame")
	}
	// The heavy subscriber fills to just under maxSubBytes; the tight hub
	// cap fits its two queued frames but not a third frame for the healthy
	// subscriber on top of them.
	hub.maxSubBytes = 2*frameLen + frameLen/2
	hub.maxHubQueuedBytes = 2*frameLen + frameLen/2
	heavy := &sseSubscriber{ch: make(chan []byte, 8)}
	hub.mu.Lock()
	hub.subscribers[heavy] = struct{}{}
	hub.mu.Unlock()
	hub.IngestMessage(msg(1, 1010))
	hub.IngestMessage(msg(2, 1020))
	if got := heavy.queuedBytes.Load(); got != 2*frameLen {
		t.Fatalf("heavy queued bytes = %d, want %d", got, 2*frameLen)
	}
	healthy := &sseSubscriber{ch: make(chan []byte, 8)}
	hub.mu.Lock()
	hub.subscribers[healthy] = struct{}{}
	hub.mu.Unlock()

	hub.IngestMessage(msg(3, 1030))
	hub.mu.Lock()
	_, heavyPresent := hub.subscribers[heavy]
	_, healthyPresent := hub.subscribers[healthy]
	heavyClosed := heavy.closed
	hub.mu.Unlock()
	if heavyPresent || !heavyClosed {
		t.Fatalf("heavy consumer not evicted/closed: present=%v closed=%v", heavyPresent, heavyClosed)
	}
	if !healthyPresent {
		t.Fatal("healthy 0-byte subscriber dropped on hub-wide budget exhaustion")
	}
	if got := healthy.queuedBytes.Load(); got != frameLen {
		t.Fatalf("healthy queued bytes = %d, want %d", got, frameLen)
	}
	if got := hub.QueuedBytes(); got != frameLen {
		t.Fatalf("hub queued bytes = %d, want %d", got, frameLen)
	}
}

// Audit 76 P2-2: when the hub cap cannot fit a frame even with no
// consumer to evict, the healthy subscriber is skipped, not closed.
func TestStreamHubHubBudgetDefersWithoutDroppingHealthySubscriber(t *testing.T) {
	hub := NewStreamHub(nil, nil)
	msg := func(id uint64, rec int64) upstreamMsg {
		return upstreamMsg{
			Type: "event", ID: id, EventName: "e",
			Detail: json.RawMessage(`{"pad":"x"}`), RecordedAtMs: rec,
		}
	}
	hub.IngestMessage(upstreamMsg{Type: "ready", LatestID: 0, RecordedAtMs: 1000})
	frameLen := int64(len(formatSSEEvent(msg(1, 1010))))
	if frameLen <= 1 {
		t.Fatalf("unexpected frame length %d", frameLen)
	}
	hub.maxHubQueuedBytes = frameLen - 1
	sub := &sseSubscriber{ch: make(chan []byte, 8)}
	hub.mu.Lock()
	hub.subscribers[sub] = struct{}{}
	hub.mu.Unlock()

	hub.IngestMessage(msg(1, 1010))
	hub.mu.Lock()
	_, present := hub.subscribers[sub]
	closed := sub.closed
	hub.mu.Unlock()
	if !present || closed {
		t.Fatalf("healthy subscriber dropped when no consumer evictable: present=%v closed=%v", present, closed)
	}
	if got := sub.queuedBytes.Load(); got != 0 {
		t.Fatalf("deferred subscriber queued bytes = %d, want 0", got)
	}
	if got := hub.QueuedBytes(); got != 0 {
		t.Fatalf("hub queued bytes after defer = %d, want 0", got)
	}
}

func TestStreamHubConcurrentSubscriberCap(t *testing.T) {
	hub := NewStreamHub(nil, nil)
	hub.maxSubscribers = 2
	if _, _, _, _, err := hub.attachSubscriberChecked(0, false); err != nil {
		t.Fatal(err)
	}
	// Keep the first two subscribers attached.
	sub1 := firstSubscriber(t, hub)
	_, _, _, _, err := hub.attachSubscriberChecked(0, false)
	if err != nil {
		t.Fatal(err)
	}
	sub2 := lastOtherSubscriber(t, hub, sub1)
	defer hub.detachSubscriber(sub1)
	defer hub.detachSubscriber(sub2)
	if _, _, _, s, err := hub.attachSubscriberChecked(0, false); !errors.Is(err, errStreamAtCapacity) || s != nil {
		t.Fatalf("third attach = sub=%v err=%v, want capacity error", s, err)
	}

	hub.IngestMessage(upstreamMsg{Type: "ready", LatestID: 0, RecordedAtMs: 1000})
	srv := httptest.NewServer(http.HandlerFunc(hub.ServeSSE))
	defer srv.Close()
	resp, err := http.Get(srv.URL + "/api/stream")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusServiceUnavailable || !strings.Contains(string(body), "stream subscriber limit reached") {
		t.Fatalf("at-capacity SSE status=%d body=%s", resp.StatusCode, body)
	}

	hub.detachSubscriber(sub2)
	_, _, _, sub3, err := hub.attachSubscriberChecked(0, false)
	if err != nil || sub3 == nil {
		t.Fatalf("attach after detach: sub=%v err=%v", sub3, err)
	}
	hub.detachSubscriber(sub3)
}

func firstSubscriber(t *testing.T, hub *StreamHub) *sseSubscriber {
	t.Helper()
	hub.mu.Lock()
	defer hub.mu.Unlock()
	for s := range hub.subscribers {
		return s
	}
	t.Fatal("no subscriber attached")
	return nil
}

func lastOtherSubscriber(t *testing.T, hub *StreamHub, not *sseSubscriber) *sseSubscriber {
	t.Helper()
	hub.mu.Lock()
	defer hub.mu.Unlock()
	for s := range hub.subscribers {
		if s != not {
			return s
		}
	}
	t.Fatal("second subscriber not attached")
	return nil
}

type deadlineWriter struct {
	header   http.Header
	deadline atomic.Int64
	writes   atomic.Int32
}

func (w *deadlineWriter) Header() http.Header {
	if w.header == nil {
		w.header = make(http.Header)
	}
	return w.header
}
func (w *deadlineWriter) WriteHeader(int) {}
func (w *deadlineWriter) Write(p []byte) (int, error) {
	w.writes.Add(1)
	dl := w.deadline.Load()
	if dl == 0 {
		return 0, errors.New("write attempted without a deadline")
	}
	if d := time.Until(time.Unix(0, dl)); d > 0 {
		time.Sleep(d)
	}
	return 0, os.ErrDeadlineExceeded
}
func (w *deadlineWriter) Flush() {}
func (w *deadlineWriter) SetWriteDeadline(t time.Time) error {
	w.deadline.Store(t.UnixNano())
	return nil
}

func TestStreamHubSSEWriteDeadlineStalledClient(t *testing.T) {
	hub := NewStreamHub(nil, nil)
	hub.writeTimeout = 20 * time.Millisecond
	hub.IngestMessage(upstreamMsg{Type: "ready", LatestID: 0, RecordedAtMs: 1000})
	tw := &deadlineWriter{}
	req := httptest.NewRequest(http.MethodGet, "/api/stream", nil)
	done := make(chan struct{})
	go func() {
		hub.ServeSSE(tw, req)
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("ServeSSE hung on stalled write despite per-write deadline")
	}
	if tw.writes.Load() < 1 {
		t.Fatal("ServeSSE never attempted a write")
	}
	if tw.deadline.Load() == 0 {
		t.Fatal("SSE write did not set a deadline via ResponseController")
	}
}

type gateWriter struct {
	mu          sync.Mutex
	header      http.Header
	buf         bytes.Buffer
	writes      int
	gateAt      int
	entered     chan struct{}
	release     chan struct{}
	enteredOnce sync.Once
}

func (w *gateWriter) Header() http.Header {
	if w.header == nil {
		w.header = make(http.Header)
	}
	return w.header
}
func (w *gateWriter) WriteHeader(int) {}
func (w *gateWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	w.writes++
	n := w.writes
	w.mu.Unlock()
	if w.gateAt > 0 && n == w.gateAt {
		w.enteredOnce.Do(func() { close(w.entered) })
		<-w.release
	}
	w.mu.Lock()
	w.buf.Write(p)
	w.mu.Unlock()
	return len(p), nil
}
func (w *gateWriter) Flush() {}
func (w *gateWriter) bytes() string {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.buf.String()
}
func (w *gateWriter) written() int {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.writes
}

func parseResyncFrame(t *testing.T, out string) (reason string, afterEventID int64) {
	t.Helper()
	marker := "event: resync\ndata: "
	idx := strings.Index(out, marker)
	if idx < 0 {
		t.Fatalf("no resync frame in SSE output: %q", out)
	}
	rest := out[idx+len(marker):]
	if nl := strings.IndexByte(rest, '\n'); nl >= 0 {
		rest = rest[:nl]
	}
	var payload struct {
		Reason       string `json:"reason"`
		AfterEventID *int64 `json:"after_event_id"`
	}
	if err := json.Unmarshal([]byte(rest), &payload); err != nil {
		t.Fatalf("parse resync payload %q: %v", rest, err)
	}
	if payload.AfterEventID == nil {
		t.Fatalf("resync payload lacks after_event_id: %s", rest)
	}
	return payload.Reason, *payload.AfterEventID
}

func TestStreamHubSlowConsumerResyncUsesLastDeliveredID(t *testing.T) {
	hub := NewStreamHub(nil, nil)
	hub.IngestMessage(upstreamMsg{Type: "ready", LatestID: 10, RecordedAtMs: 1000})
	event := func(id uint64, rec int64) upstreamMsg {
		return upstreamMsg{
			Type: "event", ID: id, EventName: "e",
			Detail: json.RawMessage(`{"pad":"x"}`), RecordedAtMs: rec,
		}
	}
	frameLen := int64(len(formatSSEEvent(event(11, 1010))))
	// Event 11's in-flight bytes stay charged until its write+flush completes,
	// so the budget must fit the in-flight frame plus one queued frame, not two.
	hub.maxSubBytes = 2*frameLen + frameLen/2
	tw := &gateWriter{
		gateAt:  3, // retry, ready, then the first live event
		entered: make(chan struct{}),
		release: make(chan struct{}),
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	req := httptest.NewRequest(http.MethodGet, "/api/stream?after=10", nil).WithContext(ctx)
	done := make(chan struct{})
	go func() {
		hub.ServeSSE(tw, req)
		close(done)
	}()
	deadline := time.Now().Add(2 * time.Second)
	for tw.written() < 2 && time.Now().Before(deadline) {
		time.Sleep(2 * time.Millisecond)
	}
	if tw.written() < 2 {
		t.Fatalf("SSE did not reach ready (writes=%d)", tw.written())
	}

	hub.IngestMessage(event(11, 1010))
	select {
	case <-tw.entered:
	case <-time.After(2 * time.Second):
		t.Fatal("handler never blocked writing event 11")
	}
	// Event 11's write is blocked and its bytes remain charged: queue event 12
	// (fits) and event 13 (exceeds cap, drops the subscriber).
	hub.IngestMessage(event(12, 1020))
	hub.IngestMessage(event(13, 1030))
	close(tw.release)
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("ServeSSE did not finish after slow-consumer drop")
	}
	reason, after := parseResyncFrame(t, tw.bytes())
	if reason != "slow_consumer" || after != 12 {
		t.Fatalf("resync reason=%q after_event_id=%d, want slow_consumer after 12 (not initial 10)", reason, after)
	}
}

func TestStreamHubShutdownResyncUsesReplayedEventID(t *testing.T) {
	hub := NewStreamHub(nil, nil)
	hub.IngestMessage(upstreamMsg{Type: "ready", LatestID: 10, RecordedAtMs: 1000})
	hub.IngestMessage(upstreamMsg{Type: "event", ID: 11, EventName: "e", Detail: json.RawMessage(`{}`), RecordedAtMs: 1010})
	hub.IngestMessage(upstreamMsg{Type: "event", ID: 12, EventName: "e", Detail: json.RawMessage(`{}`), RecordedAtMs: 1020})
	srv := httptest.NewServer(http.HandlerFunc(hub.ServeSSE))
	defer srv.Close()
	client := &http.Client{Timeout: 5 * time.Second}
	resp, err := client.Get(srv.URL + "/api/stream?after=10")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	reader := bufio.NewReader(resp.Body)
	var pre strings.Builder
	for !strings.Contains(pre.String(), "event: ready") {
		line, err := reader.ReadString('\n')
		if err != nil {
			t.Fatalf("read ready: %v (got %q)", err, pre.String())
		}
		pre.WriteString(line)
	}
	hub.Shutdown()
	rest, err := io.ReadAll(reader)
	if err != nil {
		t.Fatal(err)
	}
	out := pre.String() + string(rest)
	if !strings.Contains(out, "id: 11\n") || !strings.Contains(out, "id: 12\n") {
		t.Fatalf("replay frames missing from SSE output: %q", out)
	}
	reason, after := parseResyncFrame(t, out)
	if reason != "server_shutdown" || after != 12 {
		t.Fatalf("shutdown resync reason=%q after_event_id=%d, want server_shutdown after 12 (not initial 10)", reason, after)
	}
}
