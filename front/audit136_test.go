package front

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestNodeLimiterPruneCooldownAudit136(t *testing.T) {
	now := time.Unix(1_795_600_000, 0)
	lim := NewNodeLimiter(func() time.Time { return now })

	lim.mu.Lock()
	for i := 0; i < ratePruneAt; i++ {
		lim.buckets[bucketKey{class: limitClassAPI, subject: fmt.Sprintf("ip-%d", i)}] = tokenBucket{tokens: 0, at: now}
	}
	lim.mu.Unlock()

	// First call at `now` runs prune once and records lastPrune.
	if !lim.AllowNode(limitClassAPI, "n1") {
		t.Fatal("first AllowNode unexpectedly refused")
	}
	lim.mu.Lock()
	firstPrune := lim.lastPrune
	lim.mu.Unlock()
	if !firstPrune.Equal(now) {
		t.Fatalf("lastPrune = %v, want %v", firstPrune, now)
	}

	// Advance less than RateWindow: prune must stay on cooldown.
	now = now.Add(RateWindow / 2)
	if !lim.AllowNode(limitClassAPI, "n2") {
		t.Fatal("second AllowNode unexpectedly refused")
	}
	lim.mu.Lock()
	secondPrune := lim.lastPrune
	lim.mu.Unlock()
	if !secondPrune.Equal(firstPrune) {
		t.Fatalf("prune ran inside cooldown: %v -> %v", firstPrune, secondPrune)
	}

	// Advance past RateWindow so all old buckets have refilled: prune runs and shrinks map.
	now = now.Add(RateWindow)
	if !lim.AllowNode(limitClassAPI, "n3") {
		t.Fatal("third AllowNode unexpectedly refused")
	}
	lim.mu.Lock()
	afterLen := len(lim.buckets)
	lim.mu.Unlock()
	if afterLen >= ratePruneAt {
		t.Fatalf("expected stale buckets pruned after RateWindow, len=%d", afterLen)
	}
}

func TestEdgeStaticETagCacheAndStreamAudit136(t *testing.T) {
	webDir := t.TempDir()
	idxPath := filepath.Join(webDir, "index.html")
	body1 := "<html>v1</html>"
	if err := os.WriteFile(idxPath, []byte(body1), 0o600); err != nil {
		t.Fatal(err)
	}

	h := &EdgeHandler{
		webDir:    webDir,
		etagCache: make(map[string]staticETagEntry),
	}

	// First GET populates ETag cache and streams body.
	rec1 := httptest.NewRecorder()
	h.serveStatic(rec1, httptest.NewRequest(http.MethodGet, "/", nil))
	if rec1.Code != http.StatusOK || rec1.Body.String() != body1 {
		t.Fatalf("GET1 = %d %q, want 200 %q", rec1.Code, rec1.Body.String(), body1)
	}
	etag1 := rec1.Header().Get("ETag")
	if etag1 == "" {
		t.Fatal("missing ETag on GET1")
	}

	// Conditional GET hits cached ETag -> 304 without body.
	req304 := httptest.NewRequest(http.MethodGet, "/", nil)
	req304.Header.Set("If-None-Match", etag1)
	rec304 := httptest.NewRecorder()
	h.serveStatic(rec304, req304)
	if rec304.Code != http.StatusNotModified || rec304.Body.Len() != 0 {
		t.Fatalf("304 = %d len=%d", rec304.Code, rec304.Body.Len())
	}

	// Updating file content + mtime invalidates cached ETag.
	body2 := "<html>version-2-updated</html>"
	if err := os.WriteFile(idxPath, []byte(body2), 0o600); err != nil {
		t.Fatal(err)
	}
	future := time.Now().Add(2 * time.Second)
	_ = os.Chtimes(idxPath, future, future)

	rec2 := httptest.NewRecorder()
	req2 := httptest.NewRequest(http.MethodGet, "/", nil)
	req2.Header.Set("If-None-Match", etag1)
	h.serveStatic(rec2, req2)
	if rec2.Code != http.StatusOK || rec2.Body.String() != body2 {
		t.Fatalf("GET2 after update = %d %q, want 200 %q", rec2.Code, rec2.Body.String(), body2)
	}
	if rec2.Header().Get("ETag") == etag1 {
		t.Fatalf("ETag did not change after file update: %q", etag1)
	}
}
