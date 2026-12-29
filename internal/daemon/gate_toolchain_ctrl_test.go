package daemon

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/thinkseek/spawn-node/internal/fakegw"
	"github.com/thinkseek/spawn-node/internal/gatetoolchain"
	"github.com/thinkseek/spawn-node/proto"
)

const tcProbeHex = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"

func makeGateToolchainTarGz(t *testing.T, ver string) ([]byte, string) {
	t.Helper()
	var buf bytes.Buffer
	gw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gw)
	writeFile := func(name, body string, mode int64) {
		if err := tw.WriteHeader(&tar.Header{Name: name, Typeflag: tar.TypeReg, Mode: mode, Size: int64(len(body))}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write([]byte(body)); err != nil {
			t.Fatal(err)
		}
	}
	writeFile("MANIFEST.json", `{"version":"`+ver+`"}`+"\n", 0o644)
	for _, b := range []string{"bwrap", "rustc", "cargo", "rustdoc", "node", "pnpm", "git", "jq", "python3"} {
		writeFile("bin/"+b, "#!/bin/sh\n", 0o755)
	}
	for _, b := range []string{"postgres", "initdb", "pg_ctl", "psql", "createdb", "dropdb"} {
		writeFile("pg/bin/"+b, "#!/bin/sh\n", 0o755)
	}
	if err := errors.Join(tw.Close(), gw.Close()); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(buf.Bytes())
	return buf.Bytes(), hex.EncodeToString(sum[:])
}

type tcHarness struct {
	n         *node
	srv       *httptest.Server
	archive   []byte
	sha       string
	dlHits    atomic.Int32
	dlStatus  atomic.Int32
	probeFail atomic.Bool
	offerMu   sync.Mutex
	offer     *proto.GateToolchainOffer
	oneShot   bool
}

func newTCHarness(t *testing.T, ver string, oneShot bool) *tcHarness {
	t.Helper()
	h := &tcHarness{n: newNode(t), oneShot: oneShot}
	h.archive, h.sha = makeGateToolchainTarGz(t, ver)
	h.dlStatus.Store(http.StatusOK)
	h.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h.dlHits.Add(1)
		code := int(h.dlStatus.Load())
		w.WriteHeader(code)
		if code == http.StatusOK {
			_, _ = w.Write(h.archive)
		}
	}))
	t.Cleanup(h.srv.Close)
	h.n.gw.OnBeat = func(_ proto.Envelope, hb proto.Heartbeat, _ []byte) fakegw.Reply {
		h.n.mu.Lock()
		h.n.beats = append(h.n.beats, hb)
		h.n.mu.Unlock()
		h.offerMu.Lock()
		cur := h.offer
		if h.oneShot {
			h.offer = nil
		}
		h.offerMu.Unlock()
		return h.n.gw.Ack(proto.Ack{NextBeatMs: 30, LeaseTTLS: 90, GateToolchain: cur})
	}
	return h
}

func (h *tcHarness) setOffer(o *proto.GateToolchainOffer) {
	h.offerMu.Lock()
	h.offer = o
	h.offerMu.Unlock()
}

func (h *tcHarness) lastBeat() (proto.Heartbeat, bool) {
	h.n.mu.Lock()
	defer h.n.mu.Unlock()
	if len(h.n.beats) == 0 {
		return proto.Heartbeat{}, false
	}
	return h.n.beats[len(h.n.beats)-1], true
}

func (h *tcHarness) start(probeInterval time.Duration) *Node {
	return h.n.startWith(func(o *Options) {
		o.HTTPS = h.srv.Client()
		o.GateToolchainProbeInterval = probeInterval
		o.ProbeGateToolchain = func(_ context.Context, _ string) (gatetoolchain.ProbeResult, error) {
			if h.probeFail.Load() {
				return gatetoolchain.ProbeResult{}, errors.New("pg16 bwrap smoke failed")
			}
			return gatetoolchain.ProbeResult{ProbeSHA256: tcProbeHex}, nil
		}
	})
}

func TestGateToolchainAutoPushDriftAndSelfHealE2E(t *testing.T) {
	h := newTCHarness(t, "v1-auto", false)
	tcDir := filepath.Join(h.n.root, "custom-tc")
	h.n.cfg.GateToolchainDir = tcDir // no gate_toolchain in config.json!
	d := h.start(0)

	eventually(t, 5*time.Second, "initial unmanaged beat", func() bool {
		hb, ok := h.lastBeat()
		return ok && hb.GateToolchain == nil && hb.State == "idle"
	})

	// Initial auto-push -> download/verify/probe/activate -> SetGatePaths -> ready.
	h.setOffer(&proto.GateToolchainOffer{Seq: 1, Version: "v1-auto", URL: h.srv.URL + "/v1.tar.gz", SHA256: h.sha, Size: int64(len(h.archive))})
	eventually(t, 10*time.Second, "initial auto-push ready", func() bool {
		hb, ok := h.lastBeat()
		return ok && hb.GateToolchain != nil && hb.GateToolchain.State == proto.GateToolchainStateReady &&
			hb.GateToolchain.Version == "v1-auto" && hb.GateToolchain.SHA256 == h.sha &&
			hb.GateToolchain.Seq == 1 && hb.GateToolchain.ProbeSHA256 == tcProbeHex &&
			hb.GateToolchain.Attempts == 0 && hb.State == "idle" && len(hb.UnreadyReasons) == 0
	})
	gp, pg, rh, git := d.Executor.GatePaths()
	wantCur := filepath.Join(tcDir, "current")
	if gp != filepath.Join(wantCur, "bin")+":/usr/local/bin:/usr/bin:/bin" || pg != filepath.Join(wantCur, "pg", "bin") ||
		rh != filepath.Join(wantCur, "rustup") || git != filepath.Join(wantCur, "bin", "git") || h.dlHits.Load() != 1 {
		t.Fatalf("hot-swap mismatch: paths=(%q,%q,%q,%q) hits=%d", gp, pg, rh, git, h.dlHits.Load())
	}

	// Inject Tier-1 drift (delete bin/jq + corrupt current symlink) -> self-drain with gate_toolchain_unhealthy.
	h.setOffer(nil)
	if err := os.Remove(filepath.Join(tcDir, "releases", "v1-auto", "bin", "jq")); err != nil {
		t.Fatal(err)
	}
	_ = os.Remove(wantCur)
	_ = os.Symlink("releases/nonexistent", wantCur)
	eventually(t, 10*time.Second, "Tier-1 drift self-drain", func() bool {
		hb, ok := h.lastBeat()
		return ok && hb.State == "draining" && slices.Contains(hb.UnreadyReasons, proto.UnreadyGateToolchainUnhealthy) &&
			hb.GateToolchain != nil && hb.GateToolchain.State == proto.GateToolchainStateFailed &&
			hb.GateToolchain.Reason == proto.GateToolchainReasonDriftDetected && hb.GateToolchain.Attempts == 1
	})
	if _, err := os.Stat(filepath.Join(tcDir, "releases", "v1-auto", ".verified-"+h.sha)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected .verified marker invalidated on drift, err=%v", err)
	}

	// Repair push accepted WHILE self-drained -> re-download -> hot-swap -> clears drain -> ready.
	h.setOffer(&proto.GateToolchainOffer{Seq: 2, Version: "v1-auto", URL: h.srv.URL + "/v1.tar.gz", SHA256: h.sha, Size: int64(len(h.archive))})
	eventually(t, 10*time.Second, "auto-repair recovery", func() bool {
		hb, ok := h.lastBeat()
		return ok && hb.State == "idle" && len(hb.UnreadyReasons) == 0 && hb.GateToolchain != nil &&
			hb.GateToolchain.State == proto.GateToolchainStateReady && hb.GateToolchain.Seq == 2 &&
			hb.GateToolchain.Reason == "" && hb.GateToolchain.Attempts == 0
	})
	if h.dlHits.Load() != 2 {
		t.Fatalf("expected repair re-download (2 hits), got %d", h.dlHits.Load())
	}
}

func TestGateToolchainDeepProbeFailureAndRecoveryE2E(t *testing.T) {
	h := newTCHarness(t, "v1-probe", false)
	h.setOffer(&proto.GateToolchainOffer{Seq: 1, Version: "v1-probe", URL: h.srv.URL + "/v1.tar.gz", SHA256: h.sha, Size: int64(len(h.archive))})
	d := h.start(50 * time.Millisecond)

	eventually(t, 10*time.Second, "ready before probe fault", func() bool {
		hb, ok := h.lastBeat()
		return ok && hb.GateToolchain != nil && hb.GateToolchain.State == proto.GateToolchainStateReady && hb.GateToolchain.Seq == 1
	})

	// Fault-triggered deep probe failure -> invalidates marker -> probe_failed + drains.
	h.setOffer(nil)
	h.probeFail.Store(true)
	d.gateToolchain.TriggerDeepProbe("exit_127")
	eventually(t, 10*time.Second, "fault-triggered deep probe failure", func() bool {
		hb, ok := h.lastBeat()
		return ok && hb.State == "draining" && slices.Contains(hb.UnreadyReasons, proto.UnreadyGateToolchainUnhealthy) &&
			hb.GateToolchain != nil && hb.GateToolchain.State == proto.GateToolchainStateFailed &&
			hb.GateToolchain.Reason == proto.GateToolchainReasonProbeFailed && hb.GateToolchain.Attempts >= 1
	})
	if _, err := os.Stat(filepath.Join(h.n.root, "gate-toolchains", "releases", "v1-probe", ".verified-"+h.sha)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected .verified marker invalidated on probe failure, err=%v", err)
	}

	// Re-push recovers node once probe passes again.
	h.probeFail.Store(false)
	h.setOffer(&proto.GateToolchainOffer{Seq: 2, Version: "v1-probe", URL: h.srv.URL + "/v1.tar.gz", SHA256: h.sha, Size: int64(len(h.archive))})
	eventually(t, 10*time.Second, "recovery after fault probe", func() bool {
		hb, ok := h.lastBeat()
		return ok && hb.State == "idle" && len(hb.UnreadyReasons) == 0 &&
			hb.GateToolchain != nil && hb.GateToolchain.State == proto.GateToolchainStateReady && hb.GateToolchain.Seq == 2
	})

	// Periodic idle deep probe detects failure without explicit gate fault trigger.
	h.setOffer(nil)
	h.probeFail.Store(true)
	eventually(t, 10*time.Second, "periodic deep probe failure", func() bool {
		hb, ok := h.lastBeat()
		return ok && hb.State == "draining" && slices.Contains(hb.UnreadyReasons, proto.UnreadyGateToolchainUnhealthy) &&
			hb.GateToolchain != nil && hb.GateToolchain.State == proto.GateToolchainStateFailed &&
			hb.GateToolchain.Reason == proto.GateToolchainReasonProbeFailed
	})
}

func TestGateToolchainFailureClassificationHTTP500AndBadHashE2E(t *testing.T) {
	h := newTCHarness(t, "v1-good", true)
	h.dlStatus.Store(http.StatusInternalServerError)
	h.start(0)

	// 1. HTTP 500 -> download_failed, attempts=1, drains cold node.
	h.setOffer(&proto.GateToolchainOffer{Seq: 1, Version: "v1-good", URL: h.srv.URL + "/a.tar.gz", SHA256: h.sha, Size: int64(len(h.archive))})
	eventually(t, 10*time.Second, "HTTP 500 download_failed", func() bool {
		hb, ok := h.lastBeat()
		return ok && hb.GateToolchain != nil && hb.GateToolchain.State == proto.GateToolchainStateFailed &&
			hb.GateToolchain.Reason == proto.GateToolchainReasonDownloadFailed && hb.GateToolchain.Attempts == 1 &&
			slices.Contains(hb.UnreadyReasons, proto.UnreadyGateToolchainUnhealthy)
	})

	// 2. Wrong SHA-256 -> hash_mismatch, attempts=2.
	h.dlStatus.Store(http.StatusOK)
	h.setOffer(&proto.GateToolchainOffer{Seq: 2, Version: "v1-good", URL: h.srv.URL + "/a.tar.gz", SHA256: tcProbeHex, Size: int64(len(h.archive))})
	eventually(t, 10*time.Second, "bad hash hash_mismatch", func() bool {
		hb, ok := h.lastBeat()
		return ok && hb.GateToolchain != nil && hb.GateToolchain.State == proto.GateToolchainStateFailed &&
			hb.GateToolchain.Reason == proto.GateToolchainReasonHashMismatch && hb.GateToolchain.Attempts == 2
	})

	// 3. Valid offer -> ready, attempts=0, clears drain.
	h.setOffer(&proto.GateToolchainOffer{Seq: 3, Version: "v1-good", URL: h.srv.URL + "/a.tar.gz", SHA256: h.sha, Size: int64(len(h.archive))})
	eventually(t, 10*time.Second, "valid offer ready", func() bool {
		hb, ok := h.lastBeat()
		return ok && hb.State == "idle" && len(hb.UnreadyReasons) == 0 &&
			hb.GateToolchain != nil && hb.GateToolchain.State == proto.GateToolchainStateReady && hb.GateToolchain.Attempts == 0
	})

	// 4. Failed upgrade preserves healthy v1 (no gate_toolchain_unhealthy drain).
	h.dlStatus.Store(http.StatusInternalServerError)
	h.setOffer(&proto.GateToolchainOffer{Seq: 4, Version: "v2-bad", URL: h.srv.URL + "/v2.tar.gz", SHA256: h.sha, Size: int64(len(h.archive))})
	eventually(t, 10*time.Second, "failed upgrade preserves healthy v1", func() bool {
		hb, ok := h.lastBeat()
		return ok && hb.GateToolchain != nil && hb.GateToolchain.State == proto.GateToolchainStateFailed &&
			hb.GateToolchain.Seq == 4 && hb.GateToolchain.Reason == proto.GateToolchainReasonDownloadFailed &&
			hb.GateToolchain.Attempts == 1 && hb.State == "idle" && len(hb.UnreadyReasons) == 0
	})
}

func TestGateToolchainDirConfigAndRootWriteGuard(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.json")
	raw, _ := json.Marshal(map[string]any{"gate_toolchain_dir": "/data00/gate-tc"})
	if err := os.WriteFile(cfgPath, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadConfig(cfgPath)
	if err != nil || cfg.ResolveGateToolchainDir("/data01/sn") != "/data00/gate-tc" {
		t.Fatalf("LoadConfig/ResolveGateToolchainDir failed: cfg=%+v err=%v", cfg, err)
	}
	if paths := rootWritePaths("/data01/sn/state", "/data01/sn", cfg); !slices.Contains(paths, "/data00/gate-tc") {
		t.Fatalf("rootWritePaths missing gate_toolchain_dir: %v", paths)
	}
	if def := rootWritePaths("/data01/sn/state", "/data01/sn", &Config{}); !slices.Contains(def, "/data01/sn/gate-toolchains") {
		t.Fatalf("rootWritePaths missing default gate-toolchains dir: %v", def)
	}
	badPath := filepath.Join(dir, "bad.json")
	_ = os.WriteFile(badPath, []byte(`{"gate_toolchain_dir":"rel/dir"}`), 0o600)
	_, err = LoadConfig(badPath)
	var fe *FieldError
	if !errors.As(err, &fe) || fe.Key != "gate_toolchain_dir" || reloadableKeys["gate_toolchain_dir"] {
		t.Fatalf("expected non-reloadable FieldError(gate_toolchain_dir), got %v", err)
	}
}

// TestGateToolchainStaleDeepProbeDoesNotClobberRepairedSeq verifies that an
// in-flight deep probe started at seq=1 cannot clobber the state (or invalidate
// the verified marker) after a same-spec repair sync completes at seq=2.
func TestGateToolchainStaleDeepProbeDoesNotClobberRepairedSeq(t *testing.T) {
	t.Run("stale failure ignored", func(t *testing.T) {
		root := t.TempDir()
		archive, sha := makeGateToolchainTarGz(t, "v1-race")
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write(archive)
		}))
		t.Cleanup(srv.Close)

		probeStarted := make(chan struct{})
		releaseProbe := make(chan struct{})
		probeDone := make(chan struct{})
		var deepProbeIntercept atomic.Bool

		c := newGateToolchainController(gateToolchainCtrlOptions{
			Root:       root,
			InstallDir: filepath.Join(root, "tc"),
			HTTP:       srv.Client(),
			Probe: func(_ context.Context, _ string) (gatetoolchain.ProbeResult, error) {
				if deepProbeIntercept.CompareAndSwap(true, false) {
					close(probeStarted)
					<-releaseProbe
					defer close(probeDone)
					return gatetoolchain.ProbeResult{}, errors.New("stale seq1 probe failure")
				}
				return gatetoolchain.ProbeResult{ProbeSHA256: tcProbeHex}, nil
			},
			ProbeInterval: time.Hour,
		})

		ctx, cancel := context.WithCancel(context.Background())
		var runWG sync.WaitGroup
		runWG.Add(1)
		go func() {
			defer runWG.Done()
			c.Run(ctx)
		}()
		t.Cleanup(func() {
			cancel()
			runWG.Wait()
		})

		offer1 := proto.GateToolchainOffer{Seq: 1, Version: "v1-race", URL: srv.URL + "/v1.tar.gz", SHA256: sha, Size: int64(len(archive))}
		c.OnOffer(ctx, offer1)
		eventually(t, 5*time.Second, "seq 1 ready", func() bool {
			b := c.Beat()
			return b != nil && b.State == proto.GateToolchainStateReady && b.Seq == 1
		})

		// Start a deep probe bound to seq 1 and pause it in flight.
		deepProbeIntercept.Store(true)
		c.TriggerDeepProbe("exit_127")
		select {
		case <-probeStarted:
		case <-time.After(5 * time.Second):
			t.Fatal("timed out waiting for deep probe to start")
		}

		// While seq 1's deep probe is blocked, simulate a repair sync to seq 2
		// for the exact same (Version, SHA256).
		c.mu.Lock()
		c.unhealthy = true
		c.mu.Unlock()
		offer2 := offer1
		offer2.Seq = 2
		c.OnOffer(ctx, offer2)
		eventually(t, 5*time.Second, "seq 2 repaired ready", func() bool {
			b := c.Beat()
			return b != nil && b.State == proto.GateToolchainStateReady && b.Seq == 2
		})

		// Now let the stale seq 1 probe return its failure.
		close(releaseProbe)
		select {
		case <-probeDone:
		case <-time.After(5 * time.Second):
			t.Fatal("timed out waiting for stale probe to exit")
		}
		// Wait for runDeepProbe to release c.probing after Probe returns.
		eventually(t, 2*time.Second, "probing flag cleared", func() bool {
			c.mu.Lock()
			defer c.mu.Unlock()
			return !c.probing
		})

		b := c.Beat()
		if b == nil || b.State != proto.GateToolchainStateReady || b.Seq != 2 || b.Reason != "" {
			t.Fatalf("stale seq 1 probe clobbered repaired seq 2 beat: %+v", b)
		}
		if c.CheckFast() {
			t.Fatalf("CheckFast reported unhealthy after stale seq 1 probe finished")
		}
		markerPath := filepath.Join(root, "tc", "releases", "v1-race", ".verified-"+sha)
		if _, err := os.Stat(markerPath); err != nil {
			t.Fatalf("stale seq 1 probe invalidated repaired verified marker: %v", err)
		}
	})

	t.Run("stale success ignored", func(t *testing.T) {
		root := t.TempDir()
		archive, sha := makeGateToolchainTarGz(t, "v1-race-ok")
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write(archive)
		}))
		t.Cleanup(srv.Close)

		const staleProbeHex = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
		probeStarted := make(chan struct{})
		releaseProbe := make(chan struct{})
		var deepProbeIntercept atomic.Bool

		c := newGateToolchainController(gateToolchainCtrlOptions{
			Root:       root,
			InstallDir: filepath.Join(root, "tc"),
			HTTP:       srv.Client(),
			Probe: func(_ context.Context, _ string) (gatetoolchain.ProbeResult, error) {
				if deepProbeIntercept.CompareAndSwap(true, false) {
					close(probeStarted)
					<-releaseProbe
					return gatetoolchain.ProbeResult{ProbeSHA256: staleProbeHex}, nil
				}
				return gatetoolchain.ProbeResult{ProbeSHA256: tcProbeHex}, nil
			},
			ProbeInterval: time.Hour,
		})

		ctx, cancel := context.WithCancel(context.Background())
		var runWG sync.WaitGroup
		runWG.Add(1)
		go func() {
			defer runWG.Done()
			c.Run(ctx)
		}()
		t.Cleanup(func() {
			cancel()
			runWG.Wait()
		})

		offer1 := proto.GateToolchainOffer{Seq: 1, Version: "v1-race-ok", URL: srv.URL + "/v1.tar.gz", SHA256: sha, Size: int64(len(archive))}
		c.OnOffer(ctx, offer1)
		eventually(t, 5*time.Second, "seq 1 ready", func() bool {
			b := c.Beat()
			return b != nil && b.State == proto.GateToolchainStateReady && b.Seq == 1
		})

		deepProbeIntercept.Store(true)
		c.TriggerDeepProbe("periodic")
		<-probeStarted

		c.mu.Lock()
		c.unhealthy = true
		c.mu.Unlock()
		offer2 := offer1
		offer2.Seq = 2
		c.OnOffer(ctx, offer2)
		eventually(t, 5*time.Second, "seq 2 ready", func() bool {
			b := c.Beat()
			return b != nil && b.State == proto.GateToolchainStateReady && b.Seq == 2
		})

		close(releaseProbe)
		eventually(t, 2*time.Second, "probing flag cleared", func() bool {
			c.mu.Lock()
			defer c.mu.Unlock()
			return !c.probing
		})

		b := c.Beat()
		if b == nil || b.ProbeSHA256 != tcProbeHex {
			t.Fatalf("stale seq 1 probe success overwrote seq 2 ProbeSHA256: %+v", b)
		}
	})
}

// TestGateToolchainHigherSeqSameSpecDriftedRedownloads verifies that a higher
// seq offer for the same (Version, SHA256) never falsely takes the .verified
// fast path on a drifted bundle (either missing file before CheckFast runs, or
// in-place corrupted content while executable and .verified remain intact).
func TestGateToolchainHigherSeqSameSpecDriftedRedownloads(t *testing.T) {
	t.Run("missing binary before CheckFast redownloads instead of .verified fast path", func(t *testing.T) {
		root := t.TempDir()
		tcDir := filepath.Join(root, "tc")
		archive, sha := makeGateToolchainTarGz(t, "v1-drift")
		var dlHits atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			dlHits.Add(1)
			_, _ = w.Write(archive)
		}))
		t.Cleanup(srv.Close)

		c := newGateToolchainController(gateToolchainCtrlOptions{
			Root:       root,
			InstallDir: tcDir,
			HTTP:       srv.Client(),
			Probe: func(context.Context, string) (gatetoolchain.ProbeResult, error) {
				return gatetoolchain.ProbeResult{ProbeSHA256: tcProbeHex}, nil
			},
			ProbeInterval: time.Hour,
		})

		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		offer1 := proto.GateToolchainOffer{Seq: 1, Version: "v1-drift", URL: srv.URL + "/v1.tar.gz", SHA256: sha, Size: int64(len(archive))}
		c.OnOffer(ctx, offer1)
		eventually(t, 5*time.Second, "seq 1 ready", func() bool {
			b := c.Beat()
			return b != nil && b.State == proto.GateToolchainStateReady && b.Seq == 1
		})
		if dlHits.Load() != 1 {
			t.Fatalf("initial dlHits = %d, want 1", dlHits.Load())
		}

		// Delete bin/jq WITHOUT calling CheckFast: .verified-<sha> still exists
		// and controller still believes state is Ready / healthy.
		jqPath := filepath.Join(tcDir, "releases", "v1-drift", "bin", "jq")
		if err := os.Remove(jqPath); err != nil {
			t.Fatal(err)
		}

		offer2 := offer1
		offer2.Seq = 2
		c.OnOffer(ctx, offer2)
		eventually(t, 5*time.Second, "seq 2 ready", func() bool {
			b := c.Beat()
			return b != nil && b.State == proto.GateToolchainStateReady && b.Seq == 2
		})
		c.wg.Wait()

		if dlHits.Load() != 2 {
			t.Fatalf("expected re-download on drifted higher-seq offer (dlHits=%d, want 2)", dlHits.Load())
		}
		if _, err := os.Stat(jqPath); err != nil {
			t.Fatalf("bin/jq was not self-healed by higher-seq offer: %v", err)
		}
	})

	t.Run("in-place corrupted binary redownloads instead of fast path", func(t *testing.T) {
		root := t.TempDir()
		tcDir := filepath.Join(root, "tc")
		archive, sha := makeGateToolchainTarGz(t, "v1-corrupt")
		var dlHits atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			dlHits.Add(1)
			_, _ = w.Write(archive)
		}))
		t.Cleanup(srv.Close)

		c := newGateToolchainController(gateToolchainCtrlOptions{
			Root:       root,
			InstallDir: tcDir,
			HTTP:       srv.Client(),
			Probe: func(context.Context, string) (gatetoolchain.ProbeResult, error) {
				return gatetoolchain.ProbeResult{ProbeSHA256: tcProbeHex}, nil
			},
			ProbeInterval: time.Hour,
		})

		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		offer1 := proto.GateToolchainOffer{Seq: 1, Version: "v1-corrupt", URL: srv.URL + "/v1.tar.gz", SHA256: sha, Size: int64(len(archive))}
		c.OnOffer(ctx, offer1)
		eventually(t, 5*time.Second, "seq 1 ready", func() bool {
			b := c.Beat()
			return b != nil && b.State == proto.GateToolchainStateReady && b.Seq == 1
		})

		// Corrupt bin/jq in place while preserving mode 0755 and .verified-<sha>.
		jqPath := filepath.Join(tcDir, "releases", "v1-corrupt", "bin", "jq")
		if err := os.WriteFile(jqPath, []byte("#!/bin/sh\necho CORRUPTED\n"), 0o755); err != nil {
			t.Fatal(err)
		}

		offer2 := offer1
		offer2.Seq = 2
		c.OnOffer(ctx, offer2)
		eventually(t, 5*time.Second, "seq 2 ready", func() bool {
			b := c.Beat()
			return b != nil && b.State == proto.GateToolchainStateReady && b.Seq == 2
		})
		c.wg.Wait()

		if dlHits.Load() != 2 {
			t.Fatalf("expected re-download on content-drifted higher-seq offer (dlHits=%d, want 2)", dlHits.Load())
		}
		got, err := os.ReadFile(jqPath)
		if err != nil {
			t.Fatal(err)
		}
		if string(got) != "#!/bin/sh\n" {
			t.Fatalf("bin/jq still corrupted after higher-seq offer: got %q", string(got))
		}
	})
}

// TestGateToolchainDeepProbeAndDriftDuringFailedUpgrade verifies that when a
// newer offer (v2) fails while the previous active version (v1) remains usable
// (unhealthy=false, beat.State=Failed, beat.Seq=v2.Seq), Tier-2 deep probes
// (both fault-triggered and periodic) still run on v1 and catch v1 corruption,
// and Tier-1 drift on v1 drains the node without distorting v2's Failed backoff
// metadata (Seq, Reason, Attempts) on the control plane.
func TestGateToolchainDeepProbeAndDriftDuringFailedUpgrade(t *testing.T) {
	t.Run("fault-triggered deep probe runs on v1 after v2 fails and drains on v1 corruption", func(t *testing.T) {
		root := t.TempDir()
		tcDir := filepath.Join(root, "tc")
		v1Tar, v1SHA := makeGateToolchainTarGz(t, "v1-active")
		var dlStatus atomic.Int32
		dlStatus.Store(http.StatusOK)
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			code := int(dlStatus.Load())
			w.WriteHeader(code)
			if code == http.StatusOK {
				_, _ = w.Write(v1Tar)
			}
		}))
		t.Cleanup(srv.Close)

		var probeCalls atomic.Int32
		var probeFail atomic.Bool
		var notifyCalls atomic.Int32

		c := newGateToolchainController(gateToolchainCtrlOptions{
			Root:       root,
			InstallDir: tcDir,
			HTTP:       srv.Client(),
			Probe: func(_ context.Context, _ string) (gatetoolchain.ProbeResult, error) {
				probeCalls.Add(1)
				if probeFail.Load() {
					return gatetoolchain.ProbeResult{}, errors.New("v1 bwrap corrupted")
				}
				return gatetoolchain.ProbeResult{ProbeSHA256: tcProbeHex}, nil
			},
			Notify:        func(string) { notifyCalls.Add(1) },
			ProbeInterval: time.Hour,
		})

		ctx, cancel := context.WithCancel(context.Background())
		var runWG sync.WaitGroup
		runWG.Add(1)
		go func() {
			defer runWG.Done()
			c.Run(ctx)
		}()
		t.Cleanup(func() {
			cancel()
			runWG.Wait()
		})

		// 1. Install v1 at seq=1 -> Ready.
		c.OnOffer(ctx, proto.GateToolchainOffer{Seq: 1, Version: "v1-active", URL: srv.URL + "/v1.tar.gz", SHA256: v1SHA, Size: int64(len(v1Tar))})
		eventually(t, 5*time.Second, "v1 ready", func() bool {
			b := c.Beat()
			return b != nil && b.State == proto.GateToolchainStateReady && b.Seq == 1
		})
		if probeCalls.Load() != 1 {
			t.Fatalf("expected 1 probe during v1 install, got %d", probeCalls.Load())
		}

		// 2. Push v2 at seq=2 which fails download -> v1 stays serving (unhealthy=false),
		// beat carries v2's Failed backoff contract.
		dlStatus.Store(http.StatusInternalServerError)
		c.OnOffer(ctx, proto.GateToolchainOffer{Seq: 2, Version: "v2-bad", URL: srv.URL + "/v2.tar.gz", SHA256: tcProbeHex, Size: 1024})
		eventually(t, 5*time.Second, "v2 sync failed while v1 stays usable", func() bool {
			b := c.Beat()
			return b != nil && b.State == proto.GateToolchainStateFailed && b.Seq == 2 &&
				b.Reason == proto.GateToolchainReasonDownloadFailed && b.Attempts == 1
		})
		if c.CheckFast() {
			t.Fatal("v1 should remain healthy (CheckFast=false) after v2 download failure")
		}

		// 3. Fault-triggered Tier-2 deep probe must still execute while beat.State == Failed.
		c.TriggerDeepProbe("exit_127")
		eventually(t, 5*time.Second, "passing deep probe ran on v1 during v2 Failed state", func() bool {
			return probeCalls.Load() >= 2
		})
		eventually(t, 2*time.Second, "probing finished", func() bool {
			c.mu.Lock()
			defer c.mu.Unlock()
			return !c.probing
		})
		if b := c.Beat(); b == nil || b.State != proto.GateToolchainStateFailed || b.Seq != 2 ||
			b.Reason != proto.GateToolchainReasonDownloadFailed || b.Attempts != 1 {
			t.Fatalf("passing deep probe altered v2 Failed backoff beat: %+v", b)
		}
		if c.CheckFast() {
			t.Fatal("v1 should still be healthy after passing deep probe")
		}

		// 4. Now v1 actually breaks; TriggerDeepProbe must catch it, drain node,
		// invalidate v1 marker, and preserve v2's Failed backoff beat.
		probeFail.Store(true)
		notifiesBefore := notifyCalls.Load()
		c.TriggerDeepProbe("host_fault")
		eventually(t, 5*time.Second, "failing deep probe drains node", func() bool {
			return probeCalls.Load() >= 3 && c.CheckFast()
		})
		if notifyCalls.Load() <= notifiesBefore {
			t.Fatal("expected Notify(EdgeSync) when deep probe marks active v1 unhealthy")
		}
		if _, err := os.Stat(filepath.Join(tcDir, "releases", "v1-active", ".verified-"+v1SHA)); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("expected v1 verified marker invalidated on deep probe failure, err=%v", err)
		}
		if b := c.Beat(); b == nil || b.State != proto.GateToolchainStateFailed || b.Seq != 2 ||
			b.Reason != proto.GateToolchainReasonDownloadFailed || b.Attempts != 1 {
			t.Fatalf("v1 deep probe failure clobbered v2 Failed backoff beat: %+v", b)
		}
	})

	t.Run("periodic deep probe catches v1 corruption during v2 Failed backoff", func(t *testing.T) {
		root := t.TempDir()
		tcDir := filepath.Join(root, "tc")
		v1Tar, v1SHA := makeGateToolchainTarGz(t, "v1-periodic")
		var dlStatus atomic.Int32
		dlStatus.Store(http.StatusOK)
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			code := int(dlStatus.Load())
			w.WriteHeader(code)
			if code == http.StatusOK {
				_, _ = w.Write(v1Tar)
			}
		}))
		t.Cleanup(srv.Close)

		var probeFail atomic.Bool
		c := newGateToolchainController(gateToolchainCtrlOptions{
			Root:       root,
			InstallDir: tcDir,
			HTTP:       srv.Client(),
			Probe: func(_ context.Context, _ string) (gatetoolchain.ProbeResult, error) {
				if probeFail.Load() {
					return gatetoolchain.ProbeResult{}, errors.New("periodic v1 broken")
				}
				return gatetoolchain.ProbeResult{ProbeSHA256: tcProbeHex}, nil
			},
			ProbeInterval: 30 * time.Millisecond,
		})

		ctx, cancel := context.WithCancel(context.Background())
		var runWG sync.WaitGroup
		runWG.Add(1)
		go func() {
			defer runWG.Done()
			c.Run(ctx)
		}()
		t.Cleanup(func() {
			cancel()
			runWG.Wait()
		})

		c.OnOffer(ctx, proto.GateToolchainOffer{Seq: 1, Version: "v1-periodic", URL: srv.URL + "/v1.tar.gz", SHA256: v1SHA, Size: int64(len(v1Tar))})
		eventually(t, 5*time.Second, "v1 ready", func() bool {
			b := c.Beat()
			return b != nil && b.State == proto.GateToolchainStateReady && b.Seq == 1
		})

		dlStatus.Store(http.StatusInternalServerError)
		c.OnOffer(ctx, proto.GateToolchainOffer{Seq: 2, Version: "v2-bad", URL: srv.URL + "/v2.tar.gz", SHA256: tcProbeHex, Size: 1024})
		eventually(t, 5*time.Second, "v2 sync failed", func() bool {
			b := c.Beat()
			return b != nil && b.State == proto.GateToolchainStateFailed && b.Seq == 2
		})

		probeFail.Store(true)
		eventually(t, 5*time.Second, "periodic deep probe catches v1 corruption", func() bool {
			return c.CheckFast()
		})
		if b := c.Beat(); b == nil || b.State != proto.GateToolchainStateFailed || b.Seq != 2 ||
			b.Reason != proto.GateToolchainReasonDownloadFailed || b.Attempts != 1 {
			t.Fatalf("periodic v1 failure clobbered v2 Failed backoff beat: %+v", b)
		}
	})

	t.Run("CheckFast drift on v1 during v2 Failed backoff drains without misattributing to v2 seq", func(t *testing.T) {
		root := t.TempDir()
		tcDir := filepath.Join(root, "tc")
		v1Tar, v1SHA := makeGateToolchainTarGz(t, "v1-drift-bg")
		var dlStatus atomic.Int32
		dlStatus.Store(http.StatusOK)
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			code := int(dlStatus.Load())
			w.WriteHeader(code)
			if code == http.StatusOK {
				_, _ = w.Write(v1Tar)
			}
		}))
		t.Cleanup(srv.Close)

		c := newGateToolchainController(gateToolchainCtrlOptions{
			Root:       root,
			InstallDir: tcDir,
			HTTP:       srv.Client(),
			Probe: func(_ context.Context, _ string) (gatetoolchain.ProbeResult, error) {
				return gatetoolchain.ProbeResult{ProbeSHA256: tcProbeHex}, nil
			},
			ProbeInterval: time.Hour,
		})

		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		c.OnOffer(ctx, proto.GateToolchainOffer{Seq: 1, Version: "v1-drift-bg", URL: srv.URL + "/v1.tar.gz", SHA256: v1SHA, Size: int64(len(v1Tar))})
		eventually(t, 5*time.Second, "v1 ready", func() bool {
			b := c.Beat()
			return b != nil && b.State == proto.GateToolchainStateReady && b.Seq == 1
		})

		dlStatus.Store(http.StatusInternalServerError)
		c.OnOffer(ctx, proto.GateToolchainOffer{Seq: 2, Version: "v2-bad", URL: srv.URL + "/v2.tar.gz", SHA256: tcProbeHex, Size: 1024})
		eventually(t, 5*time.Second, "v2 sync failed", func() bool {
			b := c.Beat()
			return b != nil && b.State == proto.GateToolchainStateFailed && b.Seq == 2 && b.Attempts == 1
		})
		c.wg.Wait()

		// Corrupt v1 on disk -> CheckFast must drain node without overwriting v2's seq=2 backoff metadata.
		if err := os.Remove(filepath.Join(tcDir, "releases", "v1-drift-bg", "bin", "jq")); err != nil {
			t.Fatal(err)
		}
		if !c.CheckFast() {
			t.Fatal("CheckFast must return true when active v1 drifts")
		}
		if _, err := os.Stat(filepath.Join(tcDir, "releases", "v1-drift-bg", ".verified-"+v1SHA)); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("expected v1 verified marker invalidated on drift, err=%v", err)
		}
		if b := c.Beat(); b == nil || b.State != proto.GateToolchainStateFailed || b.Seq != 2 ||
			b.Reason != proto.GateToolchainReasonDownloadFailed || b.Attempts != 1 {
			t.Fatalf("v1 drift misattributed to v2 seq=2 beat: %+v", b)
		}
	})
}

func TestGateToolchainSameVersionRepairDeferredWhileBusy(t *testing.T) {
	root, tcDir := t.TempDir(), filepath.Join(t.TempDir(), "tc")
	_, sha := makeGateToolchainTarGz(t, "v1-busy")
	var calls atomic.Int32
	var busy atomic.Bool
	c := newGateToolchainController(gateToolchainCtrlOptions{
		Root: root, InstallDir: tcDir,
		Ensure: func(_ context.Context, sp gatetoolchain.Spec, _ gatetoolchain.Options) (gatetoolchain.Status, error) {
			calls.Add(1)
			return gatetoolchain.Status{Ready: true, Version: sp.Version, Dir: tcDir, ActiveDir: filepath.Join(tcDir, "current"), ProbeSHA256: tcProbeHex}, nil
		},
		Probe: func(context.Context, string) (gatetoolchain.ProbeResult, error) {
			return gatetoolchain.ProbeResult{ProbeSHA256: tcProbeHex}, nil
		},
		QuickInspect: func(sp gatetoolchain.Spec, _ string) *gatetoolchain.InspectReport {
			return &gatetoolchain.InspectReport{Version: sp.Version, Issues: []string{"drift"}}
		},
		IsBusy: busy.Load, ProbeInterval: time.Hour,
	})
	ctx, cancel := context.WithCancel(context.Background())
	runDone := make(chan struct{})
	go func() { c.Run(ctx); close(runDone) }()
	t.Cleanup(func() { cancel(); <-runDone })
	offer := proto.GateToolchainOffer{Seq: 1, Version: "v1-busy", URL: "https://example.test/v1.tar.gz", SHA256: sha, Size: 1}
	c.OnOffer(ctx, offer)
	eventually(t, 5*time.Second, "seq 1 ready", func() bool {
		b := c.Beat()
		return b != nil && b.State == proto.GateToolchainStateReady && b.Seq == 1
	})
	busy.Store(true)
	offer.Seq = 2
	c.OnOffer(ctx, offer)
	time.Sleep(180 * time.Millisecond)
	if calls.Load() != 1 {
		t.Fatalf("Ensure ran while busy calls=%d", calls.Load())
	}
	busy.Store(false)
	eventually(t, 5*time.Second, "deferred repair completes", func() bool {
		b := c.Beat()
		return calls.Load() == 2 && b != nil && b.State == proto.GateToolchainStateReady && b.Seq == 2
	})
}

func TestGateToolchainOnOfferNeverAddsWaitGroupOnShutdown(t *testing.T) {
	for iter := 0; iter < 20; iter++ {
		c := newGateToolchainController(gateToolchainCtrlOptions{
			Root: t.TempDir(), InstallDir: t.TempDir(),
			Ensure: func(ctx context.Context, _ gatetoolchain.Spec, _ gatetoolchain.Options) (gatetoolchain.Status, error) {
				<-ctx.Done()
				return gatetoolchain.Status{}, ctx.Err()
			},
			Probe: func(context.Context, string) (gatetoolchain.ProbeResult, error) {
				return gatetoolchain.ProbeResult{ProbeSHA256: tcProbeHex}, nil
			},
			ProbeInterval: time.Hour,
		})
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan struct{})
		go func() { c.Run(ctx); close(done) }()
		stop := make(chan struct{})
		var wg sync.WaitGroup
		for w := 0; w < 4; w++ {
			wg.Add(1)
			go func(w int) {
				defer wg.Done()
				for seq := uint64(1); ; seq++ {
					select {
					case <-stop:
						return
					default:
					}
					c.OnOffer(ctx, proto.GateToolchainOffer{Seq: seq + uint64(w)*100000, Version: "v1-shutdown", URL: "https://example.test/a.tar.gz", SHA256: tcProbeHex, Size: 1})
				}
			}(w)
		}
		time.Sleep(2 * time.Millisecond)
		cancel()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			close(stop)
			wg.Wait()
			t.Fatalf("Run did not shut down")
		}
		close(stop)
		wg.Wait()
		c.OnOffer(context.Background(), proto.GateToolchainOffer{Seq: 999999, Version: "v1-shutdown", URL: "https://example.test/a.tar.gz", SHA256: tcProbeHex, Size: 1})
	}
}

func TestGateToolchainRetryTimerIdleZeroWakeupAndOnDemandRetry(t *testing.T) {
	var busy atomic.Bool
	var ensureCalls atomic.Int32
	c := newGateToolchainController(gateToolchainCtrlOptions{
		Root:       t.TempDir(),
		InstallDir: t.TempDir(),
		SeedSpec:   &gatetoolchain.Spec{Version: "v1-idle", SHA256: tcProbeHex},
		IsBusy:     func() bool { return busy.Load() },
		Ensure: func(_ context.Context, _ gatetoolchain.Spec, _ gatetoolchain.Options) (gatetoolchain.Status, error) {
			ensureCalls.Add(1)
			return gatetoolchain.Status{ProbeSHA256: tcProbeHex}, nil
		},
		Probe: func(context.Context, string) (gatetoolchain.ProbeResult, error) {
			return gatetoolchain.ProbeResult{ProbeSHA256: tcProbeHex}, nil
		},
		QuickInspect: func(gatetoolchain.Spec, string) *gatetoolchain.InspectReport {
			return &gatetoolchain.InspectReport{Ready: false}
		},
		ProbeInterval: time.Hour,
	})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		c.Run(ctx)
	}()
	t.Cleanup(func() {
		cancel()
		<-done
	})

	// Idle with no pending offer: zero retry timer wakeups over 180ms.
	time.Sleep(180 * time.Millisecond)
	if polls := c.retryPolls.Load(); polls != 0 {
		t.Fatalf("idle retryPolls = %d, want 0 (no perpetual 20 Hz wakeup)", polls)
	}

	// Queue a same-version repair while busy: retry timer arms and polls until idle.
	busy.Store(true)
	c.OnOffer(ctx, proto.GateToolchainOffer{
		Seq: 2, Version: "v1-idle", URL: "https://example.test/v1.tar.gz", SHA256: tcProbeHex, Size: 1,
	})
	eventually(t, 2*time.Second, "retry timer polls while busy", func() bool {
		return c.retryPolls.Load() >= 1
	})
	if ensureCalls.Load() != 0 {
		t.Fatalf("Ensure ran while busy: %d", ensureCalls.Load())
	}

	// Become idle: deferred offer completes and retry timer disarms again.
	busy.Store(false)
	eventually(t, 5*time.Second, "deferred repair completes", func() bool {
		b := c.Beat()
		return ensureCalls.Load() == 1 && b != nil && b.State == proto.GateToolchainStateReady && b.Seq == 2
	})
	settledPolls := c.retryPolls.Load()
	time.Sleep(180 * time.Millisecond)
	if after := c.retryPolls.Load(); after != settledPolls {
		t.Fatalf("retry timer stayed armed after drain: polls %d -> %d", settledPolls, after)
	}
}
