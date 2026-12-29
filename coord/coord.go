// Package coord implements the CGO_ENABLED=0 pure-stdlib E2E blind relay
// (`spawn-node coord`) forwarding `spawn-e2e-v2` ciphertext envelopes between
// paired channels with strict size, rate, and TTL enforcement and zero
// plaintext decryption or database access.
package coord

import (
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/thinkseek/spawn-node/proto"
)

const (
	// DefaultMaxEnvelopeBytes caps each forwarded ciphertext envelope (256 KiB).
	DefaultMaxEnvelopeBytes = 256 * 1024
	// DefaultEnvelopeTTL expires unread queued envelopes after 60s.
	DefaultEnvelopeTTL = 60 * time.Second
	// DefaultChannelTTL evicts idle paired channels after 10 minutes.
	DefaultChannelTTL = 10 * time.Minute
	// DefaultMaxChannels caps active paired channels cleanly.
	DefaultMaxChannels = 4096
	// DefaultMaxQueuePerPeer caps queued envelopes per peer on a channel.
	DefaultMaxQueuePerPeer = 256
	// DefaultMaxSSESubsPerPeer caps concurrent SSE streams per peer.
	DefaultMaxSSESubsPerPeer = 4
	// DefaultMaxSSESubsTotal caps concurrent SSE streams across all channels.
	DefaultMaxSSESubsTotal = 1024
	// MaxSubscriberQueueBytes caps queued SSE frame bytes per subscriber (4 MiB).
	MaxSubscriberQueueBytes int64 = 4 * 1024 * 1024
	// MaxHubQueuedBytes caps aggregate queued SSE frame bytes across all subscribers (32 MiB).
	MaxHubQueuedBytes int64 = 32 * 1024 * 1024
	// MaxOfflineQueuedBytes caps aggregate queued offline envelope bytes across all channels (32 MiB).
	MaxOfflineQueuedBytes int64 = 32 * 1024 * 1024
	// DefaultMaxQueuedPeersPerChannel caps distinct per-peer offline queues on one channel.
	DefaultMaxQueuedPeersPerChannel = 2
	// sseWriteTimeout bounds each SSE write and flush so a stalled client
	// cannot pin a handler goroutine indefinitely.
	sseWriteTimeout = 15 * time.Second
	// DefaultRatePerSec refills token buckets per peer/source.
	DefaultRatePerSec = 50.0
	// DefaultRateBurst allows short bursts per peer/source.
	DefaultRateBurst = 100.0
	// ratePruneAt triggers lazy bucket pruning when the rate table grows large.
	ratePruneAt = 16 * 1024
	// rateMaxBuckets caps rate limiter table growth under spoofed-key floods.
	rateMaxBuckets = 64 * 1024
	// ratePruneCooldown limits full-table bucket pruning to at most once per second.
	ratePruneCooldown = time.Second
	// MaxCoordTokenLen bounds SPAWN_COORD_TOKEN length.
	MaxCoordTokenLen = 256
	// MaxClockSkewMs enforces request timestamp window (±120s).
	MaxClockSkewMs int64 = 120_000
	// DefaultShutdownTimeout bounds in-flight request draining on shutdown.
	DefaultShutdownTimeout = 30 * time.Second

	requestVersion = "spawn-e2e-v2"
	replyVersion   = "spawn-e2e-reply-v2"
)

var strictB64U = base64.RawURLEncoding.Strict()

// CheckZeroDatabaseEnv enforces that the coordinator relay environment carries
// zero `*DATABASE_URL*` variables.
func CheckZeroDatabaseEnv(environ []string) error {
	for _, entry := range environ {
		k, _, _ := strings.Cut(entry, "=")
		if strings.Contains(strings.ToUpper(k), "DATABASE_URL") {
			return fmt.Errorf("coord: forbidden database environment variable %q in blind relay process", k)
		}
	}
	return nil
}

// Config configures `spawn-node coord`.
type Config struct {
	ListenAddr               string
	CoordToken               string
	MaxEnvelopeBytes         int64
	EnvelopeTTL              time.Duration
	ChannelTTL               time.Duration
	MaxChannels              int
	MaxQueuePerPeer          int
	MaxSSESubsPerPeer        int
	MaxSSESubsTotal          int
	MaxSubscriberQueueBytes  int64
	MaxHubQueuedBytes        int64
	MaxOfflineQueuedBytes    int64
	MaxQueuedPeersPerChannel int
	RatePerSec               float64
	RateBurst                float64
	ShutdownTimeout          time.Duration
	Clock                    func() time.Time
}

type queuedEnvelope struct {
	raw       json.RawMessage
	expiresAt time.Time
}

type channelState struct {
	id         string
	peers      map[string]struct{}
	queues     map[string][]queuedEnvelope
	waiters    map[string][]chan struct{}
	sseSubs    map[string]map[*sseSubscriber]struct{}
	lastActive time.Time
}

type sseSubscriber struct {
	ch          chan []byte
	queuedBytes int64
	closed      bool
}

type rateBucket struct {
	tokens float64
	at     time.Time
}

// Handler is a pure-stdlib blind relay for `spawn-e2e-v2` ciphertext envelopes.
type Handler struct {
	cfg      Config
	clock    func() time.Time
	stopCh   chan struct{}
	stopOnce sync.Once

	mu                    sync.Mutex
	closed                bool
	channels              map[string]*channelState
	buckets               map[string]rateBucket
	lastPrune             time.Time
	sseTotal              int
	sseQueuedBytes        int64
	offlineQueuedBytes    int64
	maxSubQueueBytes      int64
	maxHubQueuedBytes     int64
	maxOfflineQueuedBytes int64
}

// NewHandler validates the zero-DB boundary and token rules and returns a blind relay Handler.
func NewHandler(cfg Config) (*Handler, error) {
	if err := CheckZeroDatabaseEnv(os.Environ()); err != nil {
		return nil, err
	}
	if err := validateToken(cfg.CoordToken); err != nil {
		return nil, err
	}
	if cfg.MaxEnvelopeBytes <= 0 {
		cfg.MaxEnvelopeBytes = DefaultMaxEnvelopeBytes
	}
	if cfg.EnvelopeTTL <= 0 {
		cfg.EnvelopeTTL = DefaultEnvelopeTTL
	}
	if cfg.ChannelTTL <= 0 {
		cfg.ChannelTTL = DefaultChannelTTL
	}
	if cfg.MaxChannels <= 0 {
		cfg.MaxChannels = DefaultMaxChannels
	}
	if cfg.MaxQueuePerPeer <= 0 {
		cfg.MaxQueuePerPeer = DefaultMaxQueuePerPeer
	}
	if cfg.MaxSSESubsPerPeer <= 0 {
		cfg.MaxSSESubsPerPeer = DefaultMaxSSESubsPerPeer
	}
	if cfg.MaxSSESubsTotal <= 0 {
		cfg.MaxSSESubsTotal = DefaultMaxSSESubsTotal
	}
	if cfg.MaxSubscriberQueueBytes <= 0 {
		cfg.MaxSubscriberQueueBytes = MaxSubscriberQueueBytes
	}
	if cfg.MaxHubQueuedBytes <= 0 {
		cfg.MaxHubQueuedBytes = MaxHubQueuedBytes
	}
	if cfg.MaxOfflineQueuedBytes <= 0 {
		cfg.MaxOfflineQueuedBytes = MaxOfflineQueuedBytes
	}
	if cfg.MaxQueuedPeersPerChannel <= 0 {
		cfg.MaxQueuedPeersPerChannel = DefaultMaxQueuedPeersPerChannel
	}
	if cfg.RatePerSec <= 0 {
		cfg.RatePerSec = DefaultRatePerSec
	}
	if cfg.RateBurst <= 0 {
		cfg.RateBurst = DefaultRateBurst
	}
	clk := cfg.Clock
	if clk == nil {
		clk = time.Now
	}
	h := &Handler{
		cfg:                   cfg,
		clock:                 clk,
		stopCh:                make(chan struct{}),
		channels:              make(map[string]*channelState),
		buckets:               make(map[string]rateBucket),
		maxSubQueueBytes:      cfg.MaxSubscriberQueueBytes,
		maxHubQueuedBytes:     cfg.MaxHubQueuedBytes,
		maxOfflineQueuedBytes: cfg.MaxOfflineQueuedBytes,
	}
	go h.sweepLoop()
	return h, nil
}

// Close stops background TTL eviction and closes SSE streams.
func (h *Handler) Close() {
	h.stopOnce.Do(func() {
		close(h.stopCh)
		h.mu.Lock()
		h.closed = true
		for _, ch := range h.channels {
			for peer, subs := range ch.sseSubs {
				for sub := range subs {
					h.dropSSESubLocked(ch, peer, sub)
				}
			}
			ch.sseSubs = nil
			for _, ws := range ch.waiters {
				for _, wch := range ws {
					close(wch)
				}
			}
			ch.waiters = nil
		}
		h.mu.Unlock()
	})
}

func (h *Handler) sweepLoop() {
	interval := h.cfg.EnvelopeTTL / 2
	if interval < 50*time.Millisecond {
		interval = 50 * time.Millisecond
	}
	if interval > 5*time.Second {
		interval = 5 * time.Second
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-h.stopCh:
			return
		case <-ticker.C:
			h.SweepExpired()
		}
	}
}

// SweepExpired prunes expired queued envelopes and idle channels past ChannelTTL.
func (h *Handler) SweepExpired() {
	now := h.clock()
	h.mu.Lock()
	defer h.mu.Unlock()
	h.sweepLocked(now)
}

func expireQueueLocked(ch *channelState, peer string, now time.Time) []queuedEnvelope {
	q := ch.queues[peer]
	if len(q) == 0 {
		return nil
	}
	kept := q[:0]
	for _, env := range q {
		if now.Before(env.expiresAt) {
			kept = append(kept, env)
		}
	}
	if len(kept) < len(q) {
		clear(q[len(kept):len(q)])
	}
	if len(kept) == 0 {
		delete(ch.queues, peer)
		return nil
	}
	ch.queues[peer] = kept
	return kept
}

func (h *Handler) channelExpiredLocked(ch *channelState, now time.Time) bool {
	for _, subs := range ch.sseSubs {
		if len(subs) > 0 {
			return false
		}
	}
	return now.Sub(ch.lastActive) >= h.cfg.ChannelTTL
}

func validateToken(token string) error {
	if token == "" {
		return nil
	}
	if len(token) > MaxCoordTokenLen {
		return fmt.Errorf("coord: SPAWN_COORD_TOKEN exceeds %d bytes", MaxCoordTokenLen)
	}
	for i := 0; i < len(token); i++ {
		if token[i] < 0x21 || token[i] > 0x7e {
			return errors.New("coord: SPAWN_COORD_TOKEN must contain visible ASCII only")
		}
	}
	return nil
}

// IsLoopbackListenAddr returns true iff addr explicitly names a loopback interface.
func IsLoopbackListenAddr(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return false
	}
	host = strings.TrimSpace(host)
	if host == "" {
		return false
	}
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if !h.authorize(w, r) {
		return
	}
	path := r.URL.Path
	if path == "/coord/v1/health" {
		if r.Method != http.MethodGet {
			w.Header().Set("Allow", "GET")
			writeJSONError(w, http.StatusMethodNotAllowed, "method_not_allowed", "GET only")
			return
		}
		h.mu.Lock()
		n := len(h.channels)
		h.mu.Unlock()
		writeJSON(w, http.StatusOK, map[string]any{
			"ok":       true,
			"proto":    "spawn-coord-e2e-v2",
			"channels": n,
		})
		return
	}

	rest, ok := strings.CutPrefix(path, "/coord/v1/channels/")
	if !ok || rest == "" {
		writeJSONError(w, http.StatusNotFound, "not_found", "unknown coord route")
		return
	}
	channelID, action, ok := strings.Cut(rest, "/")
	if !ok || !isValidChannelID(channelID) {
		writeJSONError(w, http.StatusBadRequest, "bad_request", "invalid channel_id")
		return
	}

	switch action {
	case "pair":
		h.handlePair(w, r, channelID)
	case "send":
		h.handleSend(w, r, channelID)
	case "recv":
		h.handleRecv(w, r, channelID)
	case "stream":
		h.handleStream(w, r, channelID)
	default:
		writeJSONError(w, http.StatusNotFound, "not_found", "unknown channel action")
	}
}

func (h *Handler) authorize(w http.ResponseWriter, r *http.Request) bool {
	if h.cfg.CoordToken == "" {
		return true
	}
	if tok, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer "); ok && tok != "" {
		if subtle.ConstantTimeCompare([]byte(tok), []byte(h.cfg.CoordToken)) == 1 {
			return true
		}
	}
	w.Header().Set("WWW-Authenticate", "Bearer")
	writeJSONError(w, http.StatusUnauthorized, "unauthorized", "unauthorized: valid bearer token required")
	return false
}

func (h *Handler) handlePair(w http.ResponseWriter, r *http.Request, channelID string) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		writeJSONError(w, http.StatusMethodNotAllowed, "method_not_allowed", "POST only")
		return
	}
	body, status, code, msg := readBoundedBody(w, r, 1024)
	if status != 0 {
		writeJSONError(w, status, code, msg)
		return
	}
	var req struct {
		PeerID string `json:"peer_id"`
	}
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil || !isLowerHex64(req.PeerID) {
		writeJSONError(w, http.StatusBadRequest, "bad_request", "pair requires 64-hex peer_id")
		return
	}
	if _, err := dec.Token(); err != io.EOF {
		writeJSONError(w, http.StatusBadRequest, "bad_request", "trailing data in pair body")
		return
	}

	now := h.clock()
	h.mu.Lock()
	defer h.mu.Unlock()

	ch, exists := h.channels[channelID]
	if exists && h.channelExpiredLocked(ch, now) {
		h.deleteChannelLocked(channelID)
		exists = false
	}
	if !exists {
		if len(h.channels) >= h.cfg.MaxChannels {
			h.sweepLocked(now)
		}
		if len(h.channels) >= h.cfg.MaxChannels {
			writeJSONError(w, http.StatusServiceUnavailable, "busy", "coordinator channel limit reached")
			return
		}
		ch = &channelState{
			id:      channelID,
			peers:   make(map[string]struct{}),
			queues:  make(map[string][]queuedEnvelope),
			waiters: make(map[string][]chan struct{}),
			sseSubs: make(map[string]map[*sseSubscriber]struct{}),
		}
		h.channels[channelID] = ch
	}
	if _, already := ch.peers[req.PeerID]; !already && len(ch.peers) >= 2 {
		writeJSONError(w, http.StatusForbidden, "forbidden", "channel already paired to two peers")
		return
	}
	ch.peers[req.PeerID] = struct{}{}
	ch.lastActive = now

	peers := make([]string, 0, len(ch.peers))
	for p := range ch.peers {
		peers = append(peers, p)
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":         true,
		"channel_id": channelID,
		"peers":      peers,
		"ttl_s":      int64(h.cfg.ChannelTTL.Seconds()),
	})
}

func (h *Handler) handleSend(w http.ResponseWriter, r *http.Request, channelID string) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		writeJSONError(w, http.StatusMethodNotAllowed, "method_not_allowed", "POST only")
		return
	}
	raw, status, code, msg := readBoundedBody(w, r, h.cfg.MaxEnvelopeBytes)
	if status != 0 {
		writeJSONError(w, status, code, msg)
		return
	}
	if err := proto.ValidateJSON(raw); err != nil {
		writeJSONError(w, http.StatusBadRequest, "bad_request", "malformed envelope JSON")
		return
	}

	// Inspect ONLY cleartext routing metadata. Never decrypt or touch ciphertext plaintext.
	var meta struct {
		V         string `json:"v"`
		From      string `json:"from"`
		To        string `json:"to"`
		ChannelID string `json:"channel_id"`
		AtMs      *int64 `json:"at_ms"`
		CT        string `json:"ct"`
	}
	if err := json.Unmarshal(raw, &meta); err != nil {
		writeJSONError(w, http.StatusBadRequest, "bad_request", "malformed envelope JSON")
		return
	}
	if meta.V != requestVersion && meta.V != replyVersion {
		writeJSONError(w, http.StatusBadRequest, "bad_request", "unsupported envelope version")
		return
	}
	if !isLowerHex64(meta.From) || !isLowerHex64(meta.To) || meta.From == meta.To {
		writeJSONError(w, http.StatusBadRequest, "bad_request", "invalid sender or recipient id")
		return
	}
	if meta.ChannelID != channelID {
		writeJSONError(w, http.StatusBadRequest, "bad_request", "envelope channel_id mismatch")
		return
	}
	if !isStrictB64UNonEmpty(meta.CT) {
		writeJSONError(w, http.StatusBadRequest, "bad_request", "envelope ct must be strict unpadded base64url")
		return
	}
	now := h.clock()
	if meta.V == requestVersion {
		if meta.AtMs == nil {
			writeJSONError(w, http.StatusBadRequest, "bad_request", "missing at_ms")
			return
		}
		if clockSkewExceeded(*meta.AtMs, now.UnixMilli()) {
			writeJSONError(w, http.StatusConflict, "clock_skew", "envelope timestamp outside ±120s window")
			return
		}
	}

	var compacted bytes.Buffer
	if err := json.Compact(&compacted, raw); err != nil {
		writeJSONError(w, http.StatusBadRequest, "bad_request", "malformed envelope JSON")
		return
	}
	rawCopy := append([]byte(nil), compacted.Bytes()...)
	expiresAt := now.Add(h.cfg.EnvelopeTTL)
	srcIP := clientIP(r.RemoteAddr)

	h.mu.Lock()
	ch, exists := h.channels[channelID]
	if exists && h.channelExpiredLocked(ch, now) {
		h.deleteChannelLocked(channelID)
		exists = false
	}
	if !exists {
		h.mu.Unlock()
		writeJSONError(w, http.StatusForbidden, "forbidden", "channel not paired")
		return
	}
	_, fromPaired := ch.peers[meta.From]
	_, toPaired := ch.peers[meta.To]
	if !fromPaired || !toPaired {
		h.mu.Unlock()
		writeJSONError(w, http.StatusForbidden, "forbidden", "both sender and recipient must be paired on channel")
		return
	}
	if !h.allowRateLocked("src:"+srcIP, now) || !h.allowRateLocked("peer:"+channelID+":"+meta.From, now) {
		h.mu.Unlock()
		writeJSONError(w, http.StatusTooManyRequests, "rate_limited", "relay rate limit exceeded")
		return
	}

	// Deliver to live SSE subscribers first if present, else queue up to MaxQueuePerPeer.
	deliveredSSE := false
	if subs := ch.sseSubs[meta.To]; len(subs) > 0 {
		for sub := range subs {
			if h.enqueueSSELocked(ch, meta.To, sub, rawCopy) {
				deliveredSSE = true
			}
		}
	}
	q := h.expireQueueLocked(ch, meta.To, now)
	if !deliveredSSE {
		if len(q) >= h.cfg.MaxQueuePerPeer {
			h.mu.Unlock()
			writeJSONError(w, http.StatusTooManyRequests, "queue_full", "recipient queue full")
			return
		}
		if _, queued := ch.queues[meta.To]; !queued && len(ch.queues) >= h.cfg.MaxQueuedPeersPerChannel {
			h.mu.Unlock()
			writeJSONError(w, http.StatusTooManyRequests, "queue_full", "channel queued peer limit reached")
			return
		}
		n := int64(len(rawCopy))
		if h.offlineQueuedBytes+n > h.maxOfflineQueuedBytes ||
			h.sseQueuedBytes+h.offlineQueuedBytes+n > h.maxHubQueuedBytes {
			h.mu.Unlock()
			writeJSONError(w, http.StatusTooManyRequests, "queue_full", "offline queue byte budget exceeded")
			return
		}
		q = append(q, queuedEnvelope{raw: json.RawMessage(rawCopy), expiresAt: expiresAt})
		ch.queues[meta.To] = q
		h.offlineQueuedBytes += n
	}
	ch.lastActive = now

	// Wake long-poll waiters for meta.To.
	if ws := ch.waiters[meta.To]; len(ws) > 0 {
		for _, wch := range ws {
			close(wch)
		}
		delete(ch.waiters, meta.To)
	}
	queuedCount := len(q)
	h.mu.Unlock()

	writeJSON(w, http.StatusAccepted, map[string]any{
		"ok":         true,
		"queued":     queuedCount,
		"expires_ms": expiresAt.UnixMilli(),
	})
}

func (h *Handler) handleRecv(w http.ResponseWriter, r *http.Request, channelID string) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET")
		writeJSONError(w, http.StatusMethodNotAllowed, "method_not_allowed", "GET only")
		return
	}
	peer := r.URL.Query().Get("peer")
	if !isLowerHex64(peer) {
		writeJSONError(w, http.StatusBadRequest, "bad_request", "valid 64-hex peer query param required")
		return
	}
	waitMs := int64(0)
	if ws := r.URL.Query().Get("wait_ms"); ws != "" {
		v, err := strconv.ParseInt(ws, 10, 64)
		if err != nil || v < 0 || v > 30000 {
			writeJSONError(w, http.StatusBadRequest, "bad_request", "wait_ms must be 0..=30000")
			return
		}
		waitMs = v
	}

	deadline := h.clock().Add(time.Duration(waitMs) * time.Millisecond)
	for {
		select {
		case <-h.stopCh:
			writeJSON(w, http.StatusOK, map[string]any{
				"channel_id": channelID,
				"peer":       peer,
				"envelopes":  []json.RawMessage{},
			})
			return
		default:
		}
		now := h.clock()
		h.mu.Lock()
		if h.closed {
			h.mu.Unlock()
			writeJSON(w, http.StatusOK, map[string]any{
				"channel_id": channelID,
				"peer":       peer,
				"envelopes":  []json.RawMessage{},
			})
			return
		}
		ch, exists := h.channels[channelID]
		if exists && h.channelExpiredLocked(ch, now) {
			h.deleteChannelLocked(channelID)
			exists = false
		}
		if !exists {
			h.mu.Unlock()
			writeJSONError(w, http.StatusForbidden, "forbidden", "channel not paired")
			return
		}
		if _, ok := ch.peers[peer]; !ok {
			h.mu.Unlock()
			writeJSONError(w, http.StatusForbidden, "forbidden", "peer not paired on channel")
			return
		}
		ch.lastActive = now
		q := h.expireQueueLocked(ch, peer, now)
		if len(q) > 0 {
			charge := queuedEnvelopesBytes(q)
			out := make([]json.RawMessage, 0, len(q))
			for _, item := range q {
				out = append(out, item.raw)
			}
			delete(ch.queues, peer)
			h.mu.Unlock()
			defer h.releaseOfflineAfterWrite(charge)
			writeJSON(w, http.StatusOK, map[string]any{
				"channel_id": channelID,
				"peer":       peer,
				"envelopes":  out,
			})
			return
		}
		rem := deadline.Sub(now)
		if rem <= 0 {
			h.mu.Unlock()
			writeJSON(w, http.StatusOK, map[string]any{
				"channel_id": channelID,
				"peer":       peer,
				"envelopes":  []json.RawMessage{},
			})
			return
		}
		wch := make(chan struct{})
		ch.waiters[peer] = append(ch.waiters[peer], wch)
		h.mu.Unlock()

		timer := time.NewTimer(rem)
		select {
		case <-r.Context().Done():
			timer.Stop()
			h.removeWaiter(channelID, peer, wch)
			return
		case <-h.stopCh:
			timer.Stop()
			h.removeWaiter(channelID, peer, wch)
			writeJSON(w, http.StatusOK, map[string]any{
				"channel_id": channelID,
				"peer":       peer,
				"envelopes":  []json.RawMessage{},
			})
			return
		case <-wch:
			timer.Stop()
		case <-timer.C:
			h.removeWaiter(channelID, peer, wch)
		}
	}
}

func (h *Handler) removeWaiter(channelID, peer string, target chan struct{}) {
	h.mu.Lock()
	defer h.mu.Unlock()
	ch := h.channels[channelID]
	if ch == nil || ch.waiters == nil {
		return
	}
	ws := ch.waiters[peer]
	for i, c := range ws {
		if c == target {
			ch.waiters[peer] = append(ws[:i], ws[i+1:]...)
			break
		}
	}
}

func (h *Handler) handleStream(w http.ResponseWriter, r *http.Request, channelID string) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET")
		writeJSONError(w, http.StatusMethodNotAllowed, "method_not_allowed", "GET only")
		return
	}
	peer := r.URL.Query().Get("peer")
	if !isLowerHex64(peer) {
		writeJSONError(w, http.StatusBadRequest, "bad_request", "valid 64-hex peer query param required")
		return
	}

	now := h.clock()
	h.mu.Lock()
	if h.closed {
		h.mu.Unlock()
		writeJSONError(w, http.StatusServiceUnavailable, "unavailable", "coordinator closed")
		return
	}
	ch, exists := h.channels[channelID]
	if exists && h.channelExpiredLocked(ch, now) {
		h.deleteChannelLocked(channelID)
		exists = false
	}
	if !exists {
		h.mu.Unlock()
		writeJSONError(w, http.StatusForbidden, "forbidden", "channel not paired")
		return
	}
	if _, ok := ch.peers[peer]; !ok {
		h.mu.Unlock()
		writeJSONError(w, http.StatusForbidden, "forbidden", "peer not paired on channel")
		return
	}
	if len(ch.sseSubs[peer]) >= h.cfg.MaxSSESubsPerPeer {
		h.mu.Unlock()
		writeJSONError(w, http.StatusTooManyRequests, "busy", "too many SSE subscribers for peer")
		return
	}
	if h.sseTotal >= h.cfg.MaxSSESubsTotal {
		h.mu.Unlock()
		writeJSONError(w, http.StatusTooManyRequests, "busy", "too many SSE subscribers")
		return
	}
	ch.lastActive = now
	q := h.expireQueueLocked(ch, peer, now)
	backlog := make([]json.RawMessage, 0, len(q))
	for _, item := range q {
		backlog = append(backlog, item.raw)
	}
	backlogCharge := queuedEnvelopesBytes(q)
	delete(ch.queues, peer)

	sub := &sseSubscriber{ch: make(chan []byte, h.cfg.MaxQueuePerPeer)}
	if ch.sseSubs[peer] == nil {
		ch.sseSubs[peer] = make(map[*sseSubscriber]struct{})
	}
	ch.sseSubs[peer][sub] = struct{}{}
	h.sseTotal++
	h.mu.Unlock()

	defer func() {
		h.mu.Lock()
		h.dropSSESubLocked(ch, peer, sub)
		h.mu.Unlock()
	}()
	defer func() { h.releaseOfflineAfterWrite(backlogCharge) }()

	rc := http.NewResponseController(w)
	flusher, _ := w.(http.Flusher)
	w.Header().Set("Content-Type", "text/event-stream; charset=utf-8")
	w.Header().Set("Cache-Control", "no-cache, no-store")
	if err := setSSEWriteDeadline(rc); err != nil {
		return
	}
	w.WriteHeader(http.StatusOK)

	if err := setSSEWriteDeadline(rc); err != nil {
		return
	}
	if _, err := io.WriteString(w, "retry: 2000\n\n"); err != nil {
		return
	}
	for _, raw := range backlog {
		if err := setSSEWriteDeadline(rc); err != nil {
			return
		}
		if _, err := fmt.Fprintf(w, "event: envelope\ndata: %s\n\n", raw); err != nil {
			return
		}
	}
	if err := flushSSE(rc, flusher); err != nil {
		return
	}
	h.releaseOfflineAfterWrite(backlogCharge)
	backlogCharge = 0

	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-h.stopCh:
			return
		case <-r.Context().Done():
			return
		case raw, ok := <-sub.ch:
			if !ok {
				return
			}
			h.releaseSSEQueued(sub, int64(len(raw)))
			if err := setSSEWriteDeadline(rc); err != nil {
				return
			}
			if _, err := fmt.Fprintf(w, "event: envelope\ndata: %s\n\n", raw); err != nil {
				return
			}
			if err := flushSSE(rc, flusher); err != nil {
				return
			}
		case <-ticker.C:
			if err := setSSEWriteDeadline(rc); err != nil {
				return
			}
			if _, err := io.WriteString(w, ": keepalive\n\n"); err != nil {
				return
			}
			if err := flushSSE(rc, flusher); err != nil {
				return
			}
		}
	}
}

// enqueueSSELocked delivers one compact envelope to sub without blocking while
// enforcing the per-subscriber and hub-wide queued byte budgets. A slow
// subscriber over budget is dropped (channel closed) so it cannot pin memory.
// Caller holds h.mu.
func (h *Handler) enqueueSSELocked(ch *channelState, peer string, sub *sseSubscriber, data []byte) bool {
	if sub.closed {
		return false
	}
	n := int64(len(data))
	if sub.queuedBytes+n > h.maxSubQueueBytes {
		h.dropSSESubLocked(ch, peer, sub)
		return false
	}
	if h.sseQueuedBytes+h.offlineQueuedBytes+n > h.maxHubQueuedBytes {
		h.evictSSEForHubBudgetLocked(sub, n)
		if sub.closed {
			return false
		}
		if h.sseQueuedBytes+h.offlineQueuedBytes+n > h.maxHubQueuedBytes {
			return false
		}
	}
	select {
	case sub.ch <- data:
		sub.queuedBytes += n
		h.sseQueuedBytes += n
		return true
	default:
		h.dropSSESubLocked(ch, peer, sub)
		return false
	}
}

// evictSSEForHubBudgetLocked drops subscribed consumers holding queued bytes,
// largest first, until need more bytes fit under the hub-wide budget. Caller
// holds h.mu.
func (h *Handler) evictSSEForHubBudgetLocked(current *sseSubscriber, need int64) {
	for h.sseQueuedBytes+h.offlineQueuedBytes+need > h.maxHubQueuedBytes {
		var victim *sseSubscriber
		var victimCh *channelState
		var victimPeer string
		var most int64
		for _, ch := range h.channels {
			for peer, subs := range ch.sseSubs {
				for s := range subs {
					if s.closed || s.queuedBytes <= 0 {
						continue
					}
					q := s.queuedBytes
					if victim == nil || q > most || (q == most && s != current) {
						victim, victimCh, victimPeer, most = s, ch, peer, q
					}
				}
			}
		}
		if victim == nil {
			return
		}
		h.dropSSESubLocked(victimCh, victimPeer, victim)
	}
}

// dropSSESubLocked closes and removes sub, releasing any queued byte
// accounting and decrementing the total subscriber count. Caller holds h.mu.
func (h *Handler) dropSSESubLocked(ch *channelState, peer string, sub *sseSubscriber) {
	if sub == nil || sub.closed {
		return
	}
	sub.closed = true
	close(sub.ch)
	if sub.queuedBytes > 0 {
		h.sseQueuedBytes -= sub.queuedBytes
		if h.sseQueuedBytes < 0 {
			h.sseQueuedBytes = 0
		}
		sub.queuedBytes = 0
	}
	if ch != nil && ch.sseSubs != nil {
		if subs := ch.sseSubs[peer]; subs != nil {
			delete(subs, sub)
		}
	}
	if h.sseTotal > 0 {
		h.sseTotal--
	}
}

// releaseSSEQueued decrements queued byte accounting when a subscriber
// dequeues one frame; a no-op for a subscriber already dropped.
func (h *Handler) releaseSSEQueued(sub *sseSubscriber, n int64) {
	if n <= 0 {
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if !sub.closed && sub.queuedBytes >= n {
		sub.queuedBytes -= n
		h.sseQueuedBytes -= n
		if h.sseQueuedBytes < 0 {
			h.sseQueuedBytes = 0
		}
	}
}

// setSSEWriteDeadline arms a per-write deadline so a stalled SSE client
// cannot block the handler goroutine forever; writers without deadlines
// (httptest.ResponseRecorder) report ErrNotSupported and are ignored.
func setSSEWriteDeadline(rc *http.ResponseController) error {
	if err := rc.SetWriteDeadline(time.Now().Add(sseWriteTimeout)); err != nil && !errors.Is(err, http.ErrNotSupported) {
		return err
	}
	return nil
}

func flushSSE(rc *http.ResponseController, flusher http.Flusher) error {
	if flusher == nil {
		return nil
	}
	if err := setSSEWriteDeadline(rc); err != nil {
		return err
	}
	if err := rc.Flush(); err != nil && !errors.Is(err, http.ErrNotSupported) {
		return err
	}
	return nil
}

func (h *Handler) allowRateLocked(key string, now time.Time) bool {
	if len(h.buckets) >= ratePruneAt && (h.lastPrune.IsZero() || now.Sub(h.lastPrune) >= ratePruneCooldown) {
		h.lastPrune = now
		for k, b := range h.buckets {
			if b.tokens+now.Sub(b.at).Seconds()*h.cfg.RatePerSec >= h.cfg.RateBurst {
				delete(h.buckets, k)
			}
		}
	}
	b, ok := h.buckets[key]
	if !ok && len(h.buckets) >= rateMaxBuckets {
		return false
	}
	tokens := h.cfg.RateBurst
	if ok {
		elapsed := now.Sub(b.at).Seconds()
		if elapsed < 0 {
			elapsed = 0
		}
		tokens = b.tokens + elapsed*h.cfg.RatePerSec
		if tokens > h.cfg.RateBurst {
			tokens = h.cfg.RateBurst
		}
	}
	if tokens < 1.0 {
		h.buckets[key] = rateBucket{tokens: tokens, at: now}
		return false
	}
	h.buckets[key] = rateBucket{tokens: tokens - 1.0, at: now}
	return true
}

func readBoundedBody(w http.ResponseWriter, r *http.Request, maxBytes int64) ([]byte, int, string, string) {
	if len(r.TransferEncoding) > 0 || len(r.Header.Values("Transfer-Encoding")) > 0 {
		return nil, http.StatusBadRequest, "bad_request", "Transfer-Encoding is not allowed"
	}
	limited := http.MaxBytesReader(w, r.Body, maxBytes)
	body, err := io.ReadAll(limited)
	if err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			return nil, http.StatusRequestEntityTooLarge, "payload_too_large", "envelope exceeds max size"
		}
		return nil, http.StatusBadRequest, "bad_request", "failed to read request body"
	}
	if len(body) == 0 {
		return nil, http.StatusBadRequest, "bad_request", "empty request body"
	}
	return body, 0, "", ""
}

// clockSkewExceeded reports whether atMs lies outside nowMs ± MaxClockSkewMs
// without signed subtraction or negation overflow (including math.MinInt64).
func clockSkewExceeded(atMs, nowMs int64) bool {
	if atMs >= nowMs {
		return uint64(atMs)-uint64(nowMs) > uint64(MaxClockSkewMs)
	}
	return uint64(nowMs)-uint64(atMs) > uint64(MaxClockSkewMs)
}

func isLowerHex64(s string) bool {
	if len(s) != 64 {
		return false
	}
	for i := 0; i < 64; i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

func isValidChannelID(s string) bool {
	if len(s) == 0 || len(s) > 128 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		ok := (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '.' || c == '_' || c == ':' || c == '-'
		if !ok {
			return false
		}
	}
	return true
}

func isStrictB64UNonEmpty(s string) bool {
	if s == "" || strings.ContainsAny(s, "=+/ \t\r\n") {
		return false
	}
	_, err := strictB64U.DecodeString(s)
	return err == nil
}

func clientIP(remoteAddr string) string {
	host := remoteAddr
	if h, _, err := net.SplitHostPort(remoteAddr); err == nil {
		host = h
	}
	if addr, err := netip.ParseAddr(strings.TrimSpace(host)); err == nil {
		return addr.String()
	}
	return "127.0.0.1"
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	b, _ := json.Marshal(payload)
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store, no-transform")
	setUnaryWriteDeadline(w)
	w.WriteHeader(status)
	_, _ = w.Write(b)
}

func writeJSONError(w http.ResponseWriter, status int, code, msg string) {
	writeJSON(w, status, map[string]any{
		"error": msg,
		"code":  code,
	})
}

// newHTTPServer builds the coord HTTP server: ReadTimeout bounds slow
// request bodies; WriteTimeout stays unset so long-lived SSE streams work.
func newHTTPServer(h http.Handler, baseCtx context.Context) *http.Server {
	return &http.Server{
		Handler:           h,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		IdleTimeout:       120 * time.Second,
		BaseContext:       func(net.Listener) context.Context { return baseCtx },
	}
}

// ListenAndServe runs the HTTP blind relay until ctx is canceled.
func ListenAndServe(ctx context.Context, cfg Config) error {
	if err := CheckZeroDatabaseEnv(os.Environ()); err != nil {
		return err
	}
	if cfg.ShutdownTimeout < 0 {
		return fmt.Errorf("coord: negative shutdown timeout %s", cfg.ShutdownTimeout)
	}
	shutdownTimeout := cfg.ShutdownTimeout
	if shutdownTimeout == 0 {
		shutdownTimeout = DefaultShutdownTimeout
	}
	if cfg.ListenAddr == "" {
		cfg.ListenAddr = "127.0.0.1:8792"
	}
	if err := validateToken(cfg.CoordToken); err != nil {
		return err
	}
	if !IsLoopbackListenAddr(cfg.ListenAddr) && cfg.CoordToken == "" {
		return fmt.Errorf("coord: refusing to serve on non-loopback %s without SPAWN_COORD_TOKEN", cfg.ListenAddr)
	}
	h, err := NewHandler(cfg)
	if err != nil {
		return err
	}
	defer h.Close()

	ln, err := net.Listen("tcp", cfg.ListenAddr)
	if err != nil {
		return fmt.Errorf("coord: listen %s: %w", cfg.ListenAddr, err)
	}
	baseCtx, cancelBase := context.WithCancel(context.Background())
	defer cancelBase()
	srv := newHTTPServer(h, baseCtx)
	srv.RegisterOnShutdown(h.Close)
	errCh := make(chan error, 1)
	go func() {
		if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
		close(errCh)
	}()

	select {
	case <-ctx.Done():
		shutCtx, cancel := context.WithTimeout(context.Background(), shutdownTimeout)
		defer cancel()
		shutErr := srv.Shutdown(shutCtx)
		if shutErr != nil {
			cancelBase()
			_ = srv.Close()
		}
		serveErr := <-errCh
		if shutErr != nil {
			return fmt.Errorf("coord: graceful shutdown: %w", shutErr)
		}
		return serveErr
	case err := <-errCh:
		return err
	}
}
