package gatetoolchain

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"
)

func okProbe(context.Context, string) (ProbeResult, error) { return ProbeResult{ProbeSHA256: "p"}, nil }

func TestEnsureBusySafetySweepAndGC(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "tc")
	archive, sha := makeTarGz(t, validBundleEntries("v1"))
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write(archive) }))
	defer srv.Close()
	spec := Spec{Version: "v1", URL: srv.URL + "/v1.tar.gz", SHA256: sha, Size: int64(len(archive)), Dir: dir}
	var probes atomic.Int32
	staged := make(chan struct{})
	probeFn := func(_ context.Context, b string) (ProbeResult, error) {
		if probes.Add(1) == 2 {
			close(staged)
		}
		return ProbeResult{ProbeSHA256: filepath.Base(b)}, nil
	}
	if _, err := Ensure(context.Background(), spec, Options{HTTP: srv.Client(), Probe: probeFn}); err != nil {
		t.Fatal(err)
	}
	jq := filepath.Join(dir, "releases", "v1", "bin", "jq")
	_ = os.WriteFile(jq, []byte("OLD"), 0o755)
	var busy atomic.Bool
	busy.Store(true)
	done := make(chan error, 1)
	go func() {
		_, err := Ensure(context.Background(), spec, Options{HTTP: srv.Client(), Probe: probeFn, ForceRedownload: true, IsBusy: busy.Load})
		done <- err
	}()
	<-staged
	time.Sleep(80 * time.Millisecond)
	if got, _ := os.ReadFile(jq); string(got) != "OLD" {
		t.Fatalf("active release replaced while busy: %q", got)
	}
	busy.Store(false)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(jq); string(got) != "#!/bin/sh\n" {
		t.Fatalf("not repaired after idle: %q", got)
	}
	releases := filepath.Join(dir, "releases")
	old := time.Now().Add(-2 * time.Hour)
	mk := func(p string, isDir bool) string {
		if isDir {
			_ = os.MkdirAll(p, 0o755)
		} else {
			_ = os.WriteFile(p, []byte("x"), 0o600)
		}
		_ = os.Chtimes(p, old, old)
		return p
	}
	stale := []string{mk(filepath.Join(dir, ".download-old.tgz"), false), mk(filepath.Join(dir, ".staging-old"), true), mk(filepath.Join(releases, ".replaced-old"), true)}
	if _, err := Ensure(context.Background(), spec, Options{HTTP: srv.Client(), Probe: okProbe}); err != nil {
		t.Fatal(err)
	}
	for _, p := range stale {
		if _, err := os.Lstat(p); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("stale %s not swept: %v", p, err)
		}
	}
	for _, n := range []string{"keep-current", "junk", "busy-junk"} {
		_ = os.MkdirAll(filepath.Join(releases, n), 0o755)
	}
	_ = os.Remove(filepath.Join(dir, "current"))
	if err := os.Symlink("releases/keep-current", filepath.Join(dir, "current")); err != nil {
		t.Fatal(err)
	}
	gcReleases(releases, "v1", 1, nil)
	if _, err := os.Stat(filepath.Join(releases, "junk")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("junk not GC'd")
	}
	if _, err := os.Stat(filepath.Join(releases, "keep-current")); err != nil {
		t.Fatal("current release GC'd")
	}
	_ = os.MkdirAll(filepath.Join(releases, "busy-junk"), 0o755)
	gcReleases(releases, "v1", 1, func() bool { return true })
	if _, err := os.Stat(filepath.Join(releases, "busy-junk")); err != nil {
		t.Fatal("GC deleted release while busy")
	}
}

func TestDownloadWatchdogsAndContextAwareLock(t *testing.T) {
	oldH, oldI, oldT := downloadResponseHeaderTimeout, downloadIdleTimeout, downloadTotalTimeout
	t.Cleanup(func() { downloadResponseHeaderTimeout, downloadIdleTimeout, downloadTotalTimeout = oldH, oldI, oldT })
	for _, tc := range []struct {
		name, mode          string
		header, idle, total time.Duration
	}{
		{"header", "header", 100 * time.Millisecond, 10 * time.Second, 10 * time.Second},
		{"idle", "idle", 2 * time.Second, 100 * time.Millisecond, 5 * time.Second},
		{"total", "total", 2 * time.Second, 500 * time.Millisecond, 100 * time.Millisecond},
	} {
		t.Run(tc.name, func(t *testing.T) {
			downloadResponseHeaderTimeout, downloadIdleTimeout, downloadTotalTimeout = tc.header, tc.idle, tc.total
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if tc.mode != "header" {
					w.Header().Set("Content-Length", "1000")
					w.WriteHeader(http.StatusOK)
					if tc.mode == "idle" {
						_, _ = w.Write([]byte("x"))
					}
					if f, ok := w.(http.Flusher); ok {
						f.Flush()
					}
				}
				<-r.Context().Done()
			}))
			defer srv.Close()
			dir := filepath.Join(t.TempDir(), "tc")
			spec := Spec{Version: "v1", URL: srv.URL + "/v1.tar.gz", SHA256: testSHA, Dir: dir}
			start := time.Now()
			_, err := Ensure(context.Background(), spec, Options{HTTP: srv.Client()})
			if err == nil || ReasonOf(err) != ReasonDownloadFailed || time.Since(start) > 2*time.Second {
				t.Fatalf("%s stall: %v in %v", tc.name, err, time.Since(start))
			}
			unlock, err := lockFile(context.Background(), filepath.Join(dir, ".lock"))
			if err != nil {
				t.Fatalf("lock wedged: %v", err)
			}
			unlock()
		})
	}
	t.Run("lock context", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), ".lock")
		u, err := lockFile(context.Background(), path)
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
		defer cancel()
		if _, err := lockFile(ctx, path); !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("locked lockFile = %v", err)
		}
		u()
	})
}
