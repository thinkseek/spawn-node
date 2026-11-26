package front

import (
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// DefaultCacheTTL is the maximum lifetime of L4 shared board/pane answers in `front`.
const DefaultCacheTTL = time.Second

// CachedEntry holds one cached HTTP API answer with its weak ETag validator.
type CachedEntry struct {
	Status      int
	ContentType string
	ETag        string
	Body        []byte
	FetchedAt   time.Time
}

type cacheSnapshot struct {
	epoch   uint64
	entries map[string]*CachedEntry
}

// Cache is a D5 lock-free read L4 API answer cache using atomic.Pointer over
// copy-on-write immutable snapshots.
type Cache struct {
	ptr     atomic.Pointer[cacheSnapshot]
	writeMu sync.Mutex
	ttl     time.Duration
	now     func() time.Time
}

// NewCache creates a lock-free read L4 cache with the given TTL (defaulting to 1s).
func NewCache(ttl time.Duration) *Cache {
	if ttl <= 0 {
		ttl = DefaultCacheTTL
	}
	c := &Cache{
		ttl: ttl,
		now: time.Now,
	}
	c.ptr.Store(&cacheSnapshot{
		epoch:   0,
		entries: make(map[string]*CachedEntry),
	})
	return c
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

// PutIfEpoch inserts entry only if the cache was not invalidated since expectedEpoch.
func (c *Cache) PutIfEpoch(key string, entry *CachedEntry, expectedEpoch uint64) {
	if entry == nil {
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
	for k, v := range cur.entries {
		if now.Sub(v.FetchedAt) <= c.ttl {
			nextEntries[k] = v
		}
	}
	nextEntries[key] = &CachedEntry{
		Status:      entry.Status,
		ContentType: entry.ContentType,
		ETag:        entry.ETag,
		Body:        slices.Clone(entry.Body),
		FetchedAt:   entry.FetchedAt,
	}
	c.ptr.Store(&cacheSnapshot{
		epoch:   cur.epoch,
		entries: nextEntries,
	})
}

// Invalidate drops all cached entries atomically and bumps the invalidation epoch.
func (c *Cache) Invalidate() {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	cur := c.ptr.Load()
	c.ptr.Store(&cacheSnapshot{
		epoch:   cur.epoch + 1,
		entries: make(map[string]*CachedEntry),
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
	"/api/scorecard":       true,
	"/api/approvals":       true,
	"/api/context/digest":  true,
}

// IsCacheablePath matches `crates/spawn-cli/src/serve/answers.rs::shared`.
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

// CanonicalCacheKey returns `path` plus sorted/filtered query parameters omitting `token`.
func CanonicalCacheKey(path, rawQuery string) string {
	if rawQuery == "" {
		return path
	}
	var kept []string
	for _, pair := range strings.Split(rawQuery, "&") {
		if pair == "" || pair == "token" || strings.HasPrefix(pair, "token=") {
			continue
		}
		kept = append(kept, pair)
	}
	if len(kept) == 0 {
		return path
	}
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
