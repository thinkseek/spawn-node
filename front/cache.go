package front

import (
	"net/url"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// DefaultCacheTTL is the maximum lifetime of L4 shared board/pane answers in `front`.
const DefaultCacheTTL = time.Second

// DefaultCacheMaxBytes caps total retained L4 API response bytes in memory (Defense #11).
const DefaultCacheMaxBytes int64 = 32 * 1024 * 1024

// CachedEntry holds one cached HTTP API answer with its weak ETag validator.
type CachedEntry struct {
	Status      int
	ContentType string
	ETag        string
	Body        []byte
	FetchedAt   time.Time
	seq         uint64
}

type cacheSnapshot struct {
	epoch      uint64
	entries    map[string]*CachedEntry
	totalBytes int64
}

// Cache is a D5 lock-free read L4 API answer cache using atomic.Pointer over
// copy-on-write immutable snapshots bounded by a byte budget.
type Cache struct {
	ptr           atomic.Pointer[cacheSnapshot]
	writeMu       sync.Mutex
	ttl           time.Duration
	maxBytes      int64
	maxEntryBytes int64
	seq           uint64
	now           func() time.Time
}

// NewCache creates a lock-free read L4 cache with the given TTL (defaulting to 1s)
// and the default 32 MiB memory cap.
func NewCache(ttl time.Duration) *Cache {
	return NewCacheWithMaxBytes(ttl, DefaultCacheMaxBytes)
}

// NewCacheWithMaxBytes creates a lock-free read L4 cache with configurable TTL and
// maximum total cached byte budget (defaulting to 1s and 32 MiB when <= 0).
func NewCacheWithMaxBytes(ttl time.Duration, maxBytes int64) *Cache {
	if ttl <= 0 {
		ttl = DefaultCacheTTL
	}
	if maxBytes <= 0 {
		maxBytes = DefaultCacheMaxBytes
	}
	maxEntryBytes := maxBytes / 4
	if maxEntryBytes < 1 {
		maxEntryBytes = maxBytes
	}
	c := &Cache{
		ttl:           ttl,
		maxBytes:      maxBytes,
		maxEntryBytes: maxEntryBytes,
		now:           time.Now,
	}
	c.ptr.Store(&cacheSnapshot{
		epoch:   0,
		entries: make(map[string]*CachedEntry),
	})
	return c
}

// MaxBytes returns the configured total cache memory budget in bytes.
func (c *Cache) MaxBytes() int64 { return c.maxBytes }

// MaxEntryBytes returns the single-entry maximum cacheable size in bytes.
func (c *Cache) MaxEntryBytes() int64 { return c.maxEntryBytes }

// Bytes returns the current aggregate byte size stored in the latest cache snapshot.
func (c *Cache) Bytes() int64 { return c.ptr.Load().totalBytes }

// Len returns the number of entries stored in the latest cache snapshot.
func (c *Cache) Len() int { return len(c.ptr.Load().entries) }

func cachedEntryBytes(key string, entry *CachedEntry) int64 {
	return int64(len(key) + len(entry.ContentType) + len(entry.ETag) + len(entry.Body))
}

// Epoch returns the current invalidation epoch for race-free PutIfEpoch fills.
func (c *Cache) Epoch() uint64 {
	return c.ptr.Load().epoch
}

// Get performs a completely lock-free lookup and checks maxAcceptedAge.
func (c *Cache) Get(key string, maxAcceptedAge time.Duration) (*CachedEntry, bool) {
	if maxAcceptedAge <= 0 {
		return nil, false
	}
	snap := c.ptr.Load()
	entry, ok := snap.entries[key]
	if !ok || entry == nil {
		return nil, false
	}
	age := c.now().Sub(entry.FetchedAt)
	if age < 0 {
		age = 0
	}
	if age > maxAcceptedAge || age > c.ttl {
		return nil, false
	}
	return entry, true
}

// PutIfEpoch inserts entry only if the cache was not invalidated since expectedEpoch,
// enforcing both single-entry and total-cache memory byte budgets.
func (c *Cache) PutIfEpoch(key string, entry *CachedEntry, expectedEpoch uint64) {
	if entry == nil {
		return
	}
	newBytes := cachedEntryBytes(key, entry)
	if newBytes > c.maxEntryBytes || newBytes > c.maxBytes {
		return
	}
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	cur := c.ptr.Load()
	if cur.epoch != expectedEpoch {
		return
	}
	nextEntries := make(map[string]*CachedEntry, len(cur.entries)+1)
	now := c.now()
	var totalBytes int64
	for k, v := range cur.entries {
		if k == key {
			continue
		}
		if now.Sub(v.FetchedAt) <= c.ttl {
			nextEntries[k] = v
			totalBytes += cachedEntryBytes(k, v)
		}
	}
	c.seq++
	nextEntries[key] = &CachedEntry{
		Status:      entry.Status,
		ContentType: entry.ContentType,
		ETag:        entry.ETag,
		Body:        slices.Clone(entry.Body),
		FetchedAt:   entry.FetchedAt,
		seq:         c.seq,
	}
	totalBytes += newBytes
	for totalBytes > c.maxBytes && len(nextEntries) > 0 {
		victimKey := findOldestCacheEntryKey(nextEntries, key)
		victim := nextEntries[victimKey]
		delete(nextEntries, victimKey)
		totalBytes -= cachedEntryBytes(victimKey, victim)
	}
	if totalBytes < 0 {
		totalBytes = 0
	}
	c.ptr.Store(&cacheSnapshot{
		epoch:      cur.epoch,
		entries:    nextEntries,
		totalBytes: totalBytes,
	})
}

func findOldestCacheEntryKey(entries map[string]*CachedEntry, preserveKey string) string {
	var bestKey string
	var best *CachedEntry
	allowPreserve := len(entries) == 1
	for k, v := range entries {
		if !allowPreserve && k == preserveKey {
			continue
		}
		if best == nil ||
			v.FetchedAt.Before(best.FetchedAt) ||
			(v.FetchedAt.Equal(best.FetchedAt) && (v.seq < best.seq || (v.seq == best.seq && k < bestKey))) {
			bestKey = k
			best = v
		}
	}
	return bestKey
}

// Invalidate drops all cached entries atomically and bumps the invalidation epoch.
func (c *Cache) Invalidate() {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	cur := c.ptr.Load()
	c.ptr.Store(&cacheSnapshot{
		epoch:      cur.epoch + 1,
		entries:    make(map[string]*CachedEntry),
		totalBytes: 0,
	})
}

var sharedStaticPaths = map[string]bool{
	"/api/overview":        true,
	"/api/attention":       true,
	"/api/fleet":           true,
	"/api/missions":        true,
	"/api/objectives":      true,
	"/api/objectives/pane": true,
	"/api/features":        true,
	"/api/features/truth":  true,
	"/api/episodes":        true,
	"/api/scorecard":       true,
	"/api/approvals":       true,
	"/api/context/digest":  true,
}

// IsCacheablePath matches `crates/spawn-cli/src/serve/answers.rs::shared`
// plus out-of-table validator-bearing read routes (`/api/features/truth`, `/api/episodes`).
func IsCacheablePath(path string) bool {
	if sharedStaticPaths[path] {
		return true
	}
	if rest, ok := strings.CutPrefix(path, "/api/sessions/"); ok {
		seg, tail, hasSlash := strings.Cut(rest, "/")
		return hasSlash && seg != "" && tail == "pane"
	}
	return false
}

func isTokenQueryPair(pair string) bool {
	key, _, _ := strings.Cut(pair, "=")
	if key == "token" {
		return true
	}
	if decoded, err := url.QueryUnescape(key); err == nil && decoded == "token" {
		return true
	}
	return false
}

// StripTokenQuery removes empty pairs and any `token` query parameter from rawQuery
// so auth credentials never cross callers in cache keys or leak to upstream core.sock.
func StripTokenQuery(rawQuery string) string {
	if rawQuery == "" {
		return ""
	}
	var kept []string
	for _, pair := range strings.Split(rawQuery, "&") {
		if pair == "" || isTokenQueryPair(pair) {
			continue
		}
		kept = append(kept, pair)
	}
	return strings.Join(kept, "&")
}

// CanonicalCacheKey returns `path` plus sorted/filtered query parameters omitting `token`.
func CanonicalCacheKey(path, rawQuery string) string {
	if rawQuery == "" {
		return path
	}
	var kept []string
	for _, pair := range strings.Split(rawQuery, "&") {
		if pair == "" || isTokenQueryPair(pair) {
			continue
		}
		kept = append(kept, pair)
	}
	if len(kept) == 0 {
		return path
	}
	sort.Strings(kept)
	return path + "?" + strings.Join(kept, "&")
}

// AcceptedCacheAge interprets request `Cache-Control` against L4 cache TTL.
// Explicit `no-cache`, `no-store`, or `max-age=0` bypasses cache (returns 0).
func AcceptedCacheAge(cacheControl string, defaultTTL time.Duration) time.Duration {
	if defaultTTL <= 0 {
		defaultTTL = DefaultCacheTTL
	}
	if cacheControl == "" {
		return defaultTTL
	}
	for _, part := range strings.Split(cacheControl, ",") {
		d := strings.ToLower(strings.TrimSpace(part))
		if d == "no-cache" || d == "no-store" || d == "max-age=0" {
			return 0
		}
		if secRaw, ok := strings.CutPrefix(d, "max-age="); ok {
			secRaw = strings.Trim(secRaw, `"`)
			if sec, err := strconv.ParseInt(secRaw, 10, 64); err == nil {
				if sec <= 0 {
					return 0
				}
				dur := time.Duration(sec) * time.Second
				if dur < defaultTTL {
					return dur
				}
				return defaultTTL
			}
		}
	}
	return defaultTTL
}

// WeakETagMatches implements RFC 7232 weak ETag comparison for `If-None-Match`.
func WeakETagMatches(ifNoneMatch, etag string) bool {
	if ifNoneMatch == "" || etag == "" {
		return false
	}
	target := stripWeakPrefix(strings.TrimSpace(etag))
	if target == "" {
		return false
	}
	for _, item := range strings.Split(ifNoneMatch, ",") {
		cand := strings.TrimSpace(item)
		if cand == "*" || stripWeakPrefix(cand) == target {
			return true
		}
	}
	return false
}

func stripWeakPrefix(tag string) string {
	if strings.HasPrefix(tag, "W/") || strings.HasPrefix(tag, "w/") {
		return strings.TrimSpace(tag[2:])
	}
	return tag
}
