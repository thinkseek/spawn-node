package coord

import (
	"context"
	"net/http"
	"testing"
	"time"
)

// Audit 108 P2-3: the coord HTTP server has ReadTimeout set and leaves
// WriteTimeout unset so long-lived SSE streams stay open.
func TestCoordHTTPServerReadTimeoutAudit108(t *testing.T) {
	srv := newHTTPServer(http.NewServeMux(), context.Background())
	if srv.ReadTimeout != 30*time.Second {
		t.Fatalf("ReadTimeout = %v, want 30s", srv.ReadTimeout)
	}
	if srv.WriteTimeout != 0 {
		t.Fatalf("WriteTimeout = %v, want 0 for long-lived SSE streams", srv.WriteTimeout)
	}
	if srv.ReadHeaderTimeout <= 0 {
		t.Fatalf("ReadHeaderTimeout = %v, want positive", srv.ReadHeaderTimeout)
	}
}
