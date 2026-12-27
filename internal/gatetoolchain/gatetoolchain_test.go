package gatetoolchain

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

const testSHA = "e0076ff19ecf8c98659784ca06346e84dbf2007f4be5e9eba61f8bb04a8085ec"

type tarEntry struct {
	name, link string
	body       string
	mode       int64
	typ        byte
	pax        map[string]string
}

func makeTarGz(t *testing.T, entries []tarEntry) ([]byte, string) {
	t.Helper()
	var buf bytes.Buffer
	gw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gw)
	for _, e := range entries {
		typ := e.typ
		if typ == 0 {
			typ = tar.TypeReg
		}
		mode := e.mode
		if mode == 0 {
			if typ == tar.TypeDir {
				mode = 0o755
			} else {
				mode = 0o644
			}
		}
		h := &tar.Header{Name: e.name, Typeflag: typ, Mode: mode, Linkname: e.link, PAXRecords: e.pax}
		if typ == tar.TypeReg || typ == tar.TypeRegA {
			h.Size = int64(len(e.body))
		}
		if err := tw.WriteHeader(h); err != nil {
			t.Fatalf("tar header %s: %v", e.name, err)
		}
		if len(e.body) > 0 {
			if _, err := tw.Write([]byte(e.body)); err != nil {
				t.Fatalf("tar write %s: %v", e.name, err)
			}
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gw.Close(); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(buf.Bytes())
	return buf.Bytes(), hex.EncodeToString(sum[:])
}

func validBundleEntries(ver string) []tarEntry {
	entries := []tarEntry{
		{name: "MANIFEST.json", body: `{"version":"` + ver + `"}` + "\n", mode: 0o644},
		{name: "opt/", typ: tar.TypeDir},
		{name: "opt/ro/", typ: tar.TypeDir, mode: 0o555},
		{name: "opt/ro/real", body: "tool-bytes", mode: 0o755},
		{name: "opt/hard", typ: tar.TypeLink, link: "opt/ro/real"},
		{name: "bin/rel-link", typ: tar.TypeSymlink, link: "../opt/ro/real"},
	}
	for _, b := range requiredBins {
		entries = append(entries, tarEntry{name: "bin/" + b, body: "#!/bin/sh\n", mode: 0o755})
	}
	for _, b := range requiredPGBins {
		entries = append(entries, tarEntry{name: "pg/bin/" + b, body: "#!/bin/sh\n", mode: 0o755})
	}
	return entries
}

func TestSpecValidateAndPaths(t *testing.T) {
	good := Spec{Version: "v1-20261216", URL: "https://example.test/tc.tar.gz", SHA256: testSHA, Size: 1024, Dir: "/data00/tc", Keep: 2}
	if err := good.Validate(); err != nil {
		t.Fatalf("valid spec failed: %v", err)
	}
	for _, tc := range []struct {
		name string
		mod  func(*Spec)
	}{
		{"empty_ver", func(s *Spec) { s.Version = "" }},
		{"dot_ver", func(s *Spec) { s.Version = "." }},
		{"dotdot_ver", func(s *Spec) { s.Version = ".." }},
		{"slash_ver", func(s *Spec) { s.Version = "a/b" }},
		{"bad_scheme", func(s *Spec) { s.URL = "file:///etc/passwd" }},
		{"empty_host", func(s *Spec) { s.URL = "https:///tc.tar.gz" }},
		{"upper_sha", func(s *Spec) { s.SHA256 = strings.ToUpper(testSHA) }},
		{"short_sha", func(s *Spec) { s.SHA256 = "abcd" }},
		{"neg_size", func(s *Spec) { s.Size = -1 }},
		{"huge_size", func(s *Spec) { s.Size = MaxDownloadBytes + 1 }},
		{"rel_dir", func(s *Spec) { s.Dir = "rel/path" }},
		{"root_dir", func(s *Spec) { s.Dir = "/" }},
		{"unclean_dir", func(s *Spec) { s.Dir = "/data00//tc" }},
		{"neg_keep", func(s *Spec) { s.Keep = -1 }},
		{"big_keep", func(s *Spec) { s.Keep = MaxKeep + 1 }},
	} {
		s := good
		tc.mod(&s)
		if err := s.Validate(); err == nil {
			t.Errorf("%s: expected validation error", tc.name)
		}
	}
	def := good
	def.Dir = ""
	if got, want := def.ResolveDir("/var/sn"), "/var/sn/gate-toolchains"; got != want {
		t.Fatalf("ResolveDir = %q, want %q", got, want)
	}
	p := good.EffectivePaths("/var/sn")
	if p.GatePath != "/data00/tc/current/bin:/usr/local/bin:/usr/bin:/bin" ||
		p.GatePGBin != "/data00/tc/current/pg/bin" ||
		p.RustupHome != "/data00/tc/current/rustup" ||
		p.Git != "/data00/tc/current/bin/git" {
		t.Fatalf("unexpected EffectivePaths: %+v", p)
	}
}

func TestEnsureLifecycleAdoptionGCAndCleanup(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "tc")
	archive, sha := makeTarGz(t, validBundleEntries("v1"))
	var hits, probes atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		_, _ = w.Write(archive)
	}))
	defer srv.Close()

	spec := Spec{Version: "v1", URL: srv.URL + "/v1.tar.gz", SHA256: sha, Size: int64(len(archive)), Dir: dir, Keep: 2}
	probeFn := func(_ context.Context, bundleDir string) (ProbeResult, error) {
		probes.Add(1)
		return ProbeResult{ProbeSHA256: "probe-" + filepath.Base(bundleDir)}, nil
	}
	opt := Options{HTTP: srv.Client(), Probe: probeFn}

	// 1. Download, extract, probe, activate.
	st, err := Ensure(context.Background(), spec, opt)
	if err != nil || !st.Ready || !st.Downloaded || st.Adopted || hits.Load() != 1 || probes.Load() != 1 {
		t.Fatalf("1st Ensure = %+v err=%v hits=%d probes=%d", st, err, hits.Load(), probes.Load())
	}
	if link, _ := os.Readlink(filepath.Join(dir, "current")); link != "releases/v1" {
		t.Fatalf("current link = %q", link)
	}
	if fi, err := os.Stat(filepath.Join(dir, "current", "bin", "bwrap")); err != nil || fi.Mode().Perm() != 0o755 {
		t.Fatalf("bin/bwrap mode = %v err=%v", fi, err)
	}
	if b, err := os.ReadFile(filepath.Join(dir, "current", "opt", "hard")); err != nil || string(b) != "tool-bytes" {
		t.Fatalf("hardlink read = %q err=%v", b, err)
	}
	if b, err := os.ReadFile(filepath.Join(dir, "current", "bin", "rel-link")); err != nil || string(b) != "tool-bytes" {
		t.Fatalf("symlink read = %q err=%v", b, err)
	}
	if insp := QuickInspect(spec, ""); !insp.Ready || !insp.Verified {
		t.Fatalf("QuickInspect = %+v", insp)
	}

	// 2. Fast-skip (zero network, zero probe).
	st2, err := Ensure(context.Background(), spec, opt)
	if err != nil || !st2.Ready || st2.Downloaded || st2.Adopted || hits.Load() != 1 || probes.Load() != 1 {
		t.Fatalf("2nd Ensure = %+v err=%v hits=%d probes=%d", st2, err, hits.Load(), probes.Load())
	}

	// 3. Adoption of pre-existing MANIFEST.json without re-downloading + GC (keep=2).
	for i, old := range []string{"v0-oldest", "v0-older"} {
		od := filepath.Join(dir, "releases", old)
		_ = os.MkdirAll(od, 0o755)
		ts := time.Now().Add(time.Duration(-10+i) * time.Minute)
		_ = os.Chtimes(od, ts, ts)
	}
	v2Dir := filepath.Join(dir, "releases", "v2")
	_ = os.MkdirAll(v2Dir, 0o755)
	_ = os.WriteFile(filepath.Join(v2Dir, "MANIFEST.json"), []byte(`{"version":"v2","sha256":"`+testSHA+`"}`), 0o644)
	spec2 := Spec{Version: "v2", URL: srv.URL + "/unused", SHA256: testSHA, Dir: dir, Keep: 2}
	st3, err := Ensure(context.Background(), spec2, opt)
	if err != nil || !st3.Ready || !st3.Adopted || st3.Downloaded || hits.Load() != 1 || probes.Load() != 2 {
		t.Fatalf("adopt Ensure = %+v err=%v hits=%d probes=%d", st3, err, hits.Load(), probes.Load())
	}
	if link, _ := os.Readlink(filepath.Join(dir, "current")); link != "releases/v2" {
		t.Fatalf("current after adopt = %q", link)
	}
	entries, _ := os.ReadDir(filepath.Join(dir, "releases"))
	if len(entries) != 2 {
		t.Fatalf("GC expected 2 retained releases, got %d", len(entries))
	}

	// 4. Symlink-safe removeTree must never chmod symlink targets.
	outside := filepath.Join(t.TempDir(), "secret")
	_ = os.WriteFile(outside, []byte("keep"), 0o444)
	_ = os.Chmod(outside, 0o444)
	tree := filepath.Join(t.TempDir(), "stage")
	_ = os.MkdirAll(filepath.Join(tree, "ro"), 0o755)
	_ = os.Symlink(outside, filepath.Join(tree, "ro", "link"))
	_ = os.Chmod(filepath.Join(tree, "ro"), 0o500)
	if err := removeTree(tree); err != nil {
		t.Fatalf("removeTree: %v", err)
	}
	if fi, err := os.Stat(outside); err != nil || fi.Mode().Perm() != 0o444 {
		t.Fatalf("outside file altered: err=%v mode=%v", err, fi.Mode().Perm())
	}
}

func TestEnsureFailClosedSecurity(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "tc")
	goodTar, goodSHA := makeTarGz(t, validBundleEntries("v1"))
	var payload []byte
	statusCode := http.StatusOK
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(statusCode)
		_, _ = w.Write(payload)
	}))
	defer srv.Close()

	okProbe := func(context.Context, string) (ProbeResult, error) { return ProbeResult{ProbeSHA256: "ok"}, nil }
	payload = goodTar
	baseSpec := Spec{Version: "v1", URL: srv.URL + "/b.tar.gz", SHA256: goodSHA, Size: int64(len(goodTar)), Dir: dir}
	if _, err := Ensure(context.Background(), baseSpec, Options{HTTP: srv.Client(), Probe: okProbe}); err != nil {
		t.Fatalf("seed v1: %v", err)
	}

	assertPreserved := func(t *testing.T) {
		t.Helper()
		if link, _ := os.Readlink(filepath.Join(dir, "current")); link != "releases/v1" {
			t.Fatalf("current corrupted: %q", link)
		}
	}

	// HTTP 500, size mismatch, SHA mismatch + typed ReasonOf classification.
	statusCode = http.StatusInternalServerError
	if _, err := Ensure(context.Background(), Spec{Version: "v2", URL: srv.URL, SHA256: goodSHA, Dir: dir}, Options{HTTP: srv.Client(), Probe: okProbe}); err == nil || ReasonOf(err) != ReasonDownloadFailed {
		t.Fatalf("expected HTTP 500 download_failed, got err=%v reason=%q", err, ReasonOf(err))
	}
	statusCode = http.StatusOK
	if _, err := Ensure(context.Background(), Spec{Version: "v2", URL: srv.URL, SHA256: goodSHA, Size: int64(len(goodTar)) + 1, Dir: dir}, Options{HTTP: srv.Client(), Probe: okProbe}); err == nil || ReasonOf(err) != ReasonHashMismatch {
		t.Fatalf("expected size mismatch hash_mismatch, got err=%v reason=%q", err, ReasonOf(err))
	}
	if _, err := Ensure(context.Background(), Spec{Version: "v2", URL: srv.URL, SHA256: testSHA, Dir: dir}, Options{HTTP: srv.Client(), Probe: okProbe}); err == nil || ReasonOf(err) != ReasonHashMismatch {
		t.Fatalf("expected sha256 mismatch hash_mismatch, got err=%v reason=%q", err, ReasonOf(err))
	}
	assertPreserved(t)

	// Malicious tar cases.
	for _, tc := range []struct {
		name    string
		entries []tarEntry
	}{
		{"traversal", []tarEntry{{name: "../escape", body: "x"}}},
		{"abs_symlink", []tarEntry{{name: "bin/x", typ: tar.TypeSymlink, link: "/etc/passwd"}}},
		{"esc_symlink", []tarEntry{{name: "bin/x", typ: tar.TypeSymlink, link: "../../outside"}}},
		{"esc_hardlink", []tarEntry{{name: "bin/x", typ: tar.TypeLink, link: "../outside"}}},
		{"hardlink_to_symlink", []tarEntry{
			{name: "bin/a", body: "ok"},
			{name: "bin/s", typ: tar.TypeSymlink, link: "a"},
			{name: "bin/h", typ: tar.TypeLink, link: "bin/s"},
		}},
		{"write_through_symlink_dir", []tarEntry{
			{name: "sub/", typ: tar.TypeDir},
			{name: "dlink", typ: tar.TypeSymlink, link: "sub"},
			{name: "dlink/pwn", body: "x"},
		}},
		{"fifo_refused", []tarEntry{{name: "bin/pipe", typ: tar.TypeFifo}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			badTar, badSHA := makeTarGz(t, tc.entries)
			payload = badTar
			_, err := Ensure(context.Background(), Spec{Version: "v2", URL: srv.URL, SHA256: badSHA, Dir: dir}, Options{HTTP: srv.Client(), Probe: okProbe})
			if err == nil || ReasonOf(err) != ReasonExtractFailed {
				t.Fatalf("%s: expected extract_failed, got err=%v reason=%q", tc.name, err, ReasonOf(err))
			}
			assertPreserved(t)
		})
	}

	// Failed probe must clean staging, classify probe_failed, and preserve v1.
	payload = goodTar
	failProbe := func(context.Context, string) (ProbeResult, error) { return ProbeResult{}, errors.New("probe boom") }
	if _, err := Ensure(context.Background(), Spec{Version: "v2", URL: srv.URL, SHA256: goodSHA, Dir: dir}, Options{HTTP: srv.Client(), Probe: failProbe}); err == nil || ReasonOf(err) != ReasonProbeFailed {
		t.Fatalf("expected probe_failed, got err=%v reason=%q", err, ReasonOf(err))
	}
	assertPreserved(t)

	// InvalidateVerifiedMarker removes .verified-<sha> and ForceRedownload repairs even with stub probe.
	if err := InvalidateVerifiedMarker(baseSpec, ""); err != nil {
		t.Fatalf("InvalidateVerifiedMarker: %v", err)
	}
	if insp := QuickInspect(baseSpec, ""); insp.Ready || insp.Verified {
		t.Fatalf("expected unverified after InvalidateVerifiedMarker, got %+v", insp)
	}
	_ = os.Remove(filepath.Join(dir, "releases", "v1", "bin", "jq"))
	st, err := Ensure(context.Background(), baseSpec, Options{HTTP: srv.Client(), Probe: okProbe, ForceRedownload: true})
	if err != nil || !st.Downloaded || !QuickInspect(baseSpec, "").Ready {
		t.Fatalf("ForceRedownload repair failed: st=%+v err=%v", st, err)
	}
}

func TestQuickInspectDetectsFaults(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "tc")
	goodTar, goodSHA := makeTarGz(t, validBundleEntries("v1"))
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write(goodTar) }))
	defer srv.Close()
	spec := Spec{Version: "v1", URL: srv.URL, SHA256: goodSHA, Dir: dir}
	if _, err := Ensure(context.Background(), spec, Options{
		HTTP: srv.Client(), Probe: func(context.Context, string) (ProbeResult, error) { return ProbeResult{ProbeSHA256: "p"}, nil },
	}); err != nil {
		t.Fatal(err)
	}
	jit := filepath.Join(dir, "releases", "v1", "pg", "lib", "llvmjit.so")
	_ = os.MkdirAll(filepath.Dir(jit), 0o755)
	_ = os.WriteFile(jit, []byte("bad"), 0o644)
	_ = os.Remove(filepath.Join(dir, "releases", "v1", "bin", "jq"))
	rep := QuickInspect(spec, "")
	if rep.Ready || len(rep.Missing) == 0 || !strings.Contains(strings.Join(rep.Issues, ";"), "llvmjit.so") {
		t.Fatalf("expected llvmjit & missing jq issues, got %+v", rep)
	}
}

func TestQuickInspectActiveRecognizesPushedRelease(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "tc")
	v1Tar, v1SHA := makeTarGz(t, validBundleEntries("v1-seed"))
	v2Tar, v2SHA := makeTarGz(t, validBundleEntries("v2-pushed"))
	var payload []byte
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write(payload) }))
	defer srv.Close()
	okProbe := func(context.Context, string) (ProbeResult, error) { return ProbeResult{ProbeSHA256: "p"}, nil }

	payload = v1Tar
	seedSpec := Spec{Version: "v1-seed", URL: srv.URL, SHA256: v1SHA, Dir: dir}
	if _, err := Ensure(context.Background(), seedSpec, Options{HTTP: srv.Client(), Probe: okProbe}); err != nil {
		t.Fatal(err)
	}
	payload = v2Tar
	pushedSpec := Spec{Version: "v2-pushed", URL: srv.URL, SHA256: v2SHA, Dir: dir}
	if _, err := Ensure(context.Background(), pushedSpec, Options{HTTP: srv.Client(), Probe: okProbe}); err != nil {
		t.Fatal(err)
	}

	// Strict QuickInspect still flags drift against the older seedSpec.
	if strict := QuickInspect(seedSpec, ""); strict.Ready {
		t.Fatalf("expected strict QuickInspect(seedSpec) to flag symlink mismatch, got %+v", strict)
	}
	// QuickInspectActive recognizes the verified control-plane-pushed v2-pushed release.
	active := QuickInspectActive(seedSpec, "")
	if !active.Ready || !active.Verified || active.Version != "v2-pushed" {
		t.Fatalf("expected QuickInspectActive ready on v2-pushed, got %+v", active)
	}
	// Removing v2-pushed's verified marker must cause QuickInspectActive to fail.
	if err := InvalidateVerifiedMarker(pushedSpec, ""); err != nil {
		t.Fatal(err)
	}
	if unverified := QuickInspectActive(seedSpec, ""); unverified.Ready {
		t.Fatalf("expected QuickInspectActive to fail when active release lacks verified marker, got %+v", unverified)
	}
}

func TestEnsureVerifiedFastPathChecksSeqAndContentDigest(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "tc")
	archive, sha := makeTarGz(t, validBundleEntries("v1"))
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		_, _ = w.Write(archive)
	}))
	defer srv.Close()

	spec := Spec{Version: "v1", URL: srv.URL + "/v1.tar.gz", SHA256: sha, Size: int64(len(archive)), Dir: dir}
	okProbe := func(context.Context, string) (ProbeResult, error) { return ProbeResult{ProbeSHA256: "p"}, nil }

	// 1. Initial sync at seq=1 downloads and records content digest + seq.
	st, err := Ensure(context.Background(), spec, Options{HTTP: srv.Client(), Probe: okProbe, Seq: 1})
	if err != nil || !st.Downloaded || hits.Load() != 1 {
		t.Fatalf("seq=1 initial Ensure: st=%+v err=%v hits=%d", st, err, hits.Load())
	}
	if !VerifyFastPath(spec, "", 1) {
		t.Fatal("VerifyFastPath(seq=1) = false on intact bundle, want true")
	}

	// 2. Same seq=1 on intact bundle hits fast path with zero download.
	st2, err := Ensure(context.Background(), spec, Options{HTTP: srv.Client(), Probe: okProbe, Seq: 1})
	if err != nil || st2.Downloaded || hits.Load() != 1 {
		t.Fatalf("seq=1 fast-path Ensure: st=%+v err=%v hits=%d", st2, err, hits.Load())
	}

	// 3. Content drift (in-place overwrite of bin/jq) breaks fast path and forces redownload.
	jqPath := filepath.Join(dir, "releases", "v1", "bin", "jq")
	if err := os.WriteFile(jqPath, []byte("#!/bin/sh\necho CORRUPTED\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if VerifyFastPath(spec, "", 1) {
		t.Fatal("VerifyFastPath(seq=1) = true on content-drifted bundle, want false")
	}
	st3, err := Ensure(context.Background(), spec, Options{HTTP: srv.Client(), Probe: okProbe, Seq: 1})
	if err != nil || !st3.Downloaded || hits.Load() != 2 {
		t.Fatalf("content-drifted Ensure should redownload: st=%+v err=%v hits=%d", st3, err, hits.Load())
	}
	if got, _ := os.ReadFile(jqPath); string(got) != "#!/bin/sh\n" {
		t.Fatalf("bin/jq not restored after content-drift redownload: %q", string(got))
	}

	// 4. Higher seq=2 does not match seq=1 marker and forces redownload.
	if VerifyFastPath(spec, "", 2) {
		t.Fatal("VerifyFastPath(seq=2) = true against seq=1 marker, want false")
	}
	st4, err := Ensure(context.Background(), spec, Options{HTTP: srv.Client(), Probe: okProbe, Seq: 2})
	if err != nil || !st4.Downloaded || hits.Load() != 3 {
		t.Fatalf("higher-seq Ensure should redownload: st=%+v err=%v hits=%d", st4, err, hits.Load())
	}
	if !VerifyFastPath(spec, "", 2) {
		t.Fatal("VerifyFastPath(seq=2) = false after seq=2 sync, want true")
	}

	// 5. Repeat seq=2 on intact bundle hits fast path with zero download.
	st5, err := Ensure(context.Background(), spec, Options{HTTP: srv.Client(), Probe: okProbe, Seq: 2})
	if err != nil || st5.Downloaded || hits.Load() != 3 {
		t.Fatalf("seq=2 fast-path Ensure: st=%+v err=%v hits=%d", st5, err, hits.Load())
	}
}

func TestEnsureAdoptionRequiresMatchingManifestSHA256(t *testing.T) {
	okProbe := func(_ context.Context, bundleDir string) (ProbeResult, error) {
		return ProbeResult{ProbeSHA256: "probe-" + filepath.Base(bundleDir)}, nil
	}

	makeEntries := func(ver, jqBody string) []tarEntry {
		entries := validBundleEntries(ver)
		for i := range entries {
			if entries[i].name == "bin/jq" {
				entries[i].body = jqBody
			}
		}
		return entries
	}

	t.Run("same version different content with existing old verified marker redownloads", func(t *testing.T) {
		dir := filepath.Join(t.TempDir(), "tc")
		oldTar, oldSHA := makeTarGz(t, makeEntries("v1", "#!/bin/sh\necho old-v1\n"))
		newTar, newSHA := makeTarGz(t, makeEntries("v1", "#!/bin/sh\necho new-v1\n"))
		var payload []byte
		var hits atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			hits.Add(1)
			_, _ = w.Write(payload)
		}))
		defer srv.Close()

		payload = oldTar
		oldSpec := Spec{Version: "v1", URL: srv.URL + "/v1-old.tar.gz", SHA256: oldSHA, Size: int64(len(oldTar)), Dir: dir}
		if st, err := Ensure(context.Background(), oldSpec, Options{HTTP: srv.Client(), Probe: okProbe}); err != nil || !st.Downloaded {
			t.Fatalf("seed old v1: st=%+v err=%v", st, err)
		}

		payload = newTar
		newSpec := Spec{Version: "v1", URL: srv.URL + "/v1-new.tar.gz", SHA256: newSHA, Size: int64(len(newTar)), Dir: dir}
		st, err := Ensure(context.Background(), newSpec, Options{HTTP: srv.Client(), Probe: okProbe})
		if err != nil || !st.Downloaded || st.Adopted || hits.Load() != 2 {
			t.Fatalf("same-version new-sha Ensure must redownload, got st=%+v err=%v hits=%d", st, err, hits.Load())
		}
		gotJQ, err := os.ReadFile(filepath.Join(dir, "releases", "v1", "bin", "jq"))
		if err != nil || string(gotJQ) != "#!/bin/sh\necho new-v1\n" {
			t.Fatalf("bin/jq not updated to new-v1: got=%q err=%v", string(gotJQ), err)
		}
		if _, err := os.Stat(filepath.Join(dir, "releases", "v1", ".verified-"+newSHA)); err != nil {
			t.Fatalf("missing new verified marker: %v", err)
		}
		if _, err := os.Stat(filepath.Join(dir, "releases", "v1", ".verified-"+oldSHA)); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("old verified marker should be displaced, err=%v", err)
		}
	})

	t.Run("unmarked release without sha256 in manifest is not adopted", func(t *testing.T) {
		dir := filepath.Join(t.TempDir(), "tc")
		newTar, newSHA := makeTarGz(t, makeEntries("v1", "#!/bin/sh\necho real-v1\n"))
		var hits atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			hits.Add(1)
			_, _ = w.Write(newTar)
		}))
		defer srv.Close()

		relDir := filepath.Join(dir, "releases", "v1")
		if err := os.MkdirAll(filepath.Join(relDir, "bin"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(relDir, "MANIFEST.json"), []byte(`{"version":"v1"}`), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(relDir, "bin", "jq"), []byte("#!/bin/sh\necho stale\n"), 0o755); err != nil {
			t.Fatal(err)
		}

		spec := Spec{Version: "v1", URL: srv.URL + "/v1.tar.gz", SHA256: newSHA, Size: int64(len(newTar)), Dir: dir}
		st, err := Ensure(context.Background(), spec, Options{HTTP: srv.Client(), Probe: okProbe})
		if err != nil || !st.Downloaded || st.Adopted || hits.Load() != 1 {
			t.Fatalf("manifest without sha256 must not be adopted: st=%+v err=%v hits=%d", st, err, hits.Load())
		}
		gotJQ, err := os.ReadFile(filepath.Join(relDir, "bin", "jq"))
		if err != nil || string(gotJQ) != "#!/bin/sh\necho real-v1\n" {
			t.Fatalf("stale bin/jq not replaced: got=%q err=%v", string(gotJQ), err)
		}
	})

	t.Run("unmarked release with mismatched manifest sha256 is not adopted", func(t *testing.T) {
		dir := filepath.Join(t.TempDir(), "tc")
		newTar, newSHA := makeTarGz(t, makeEntries("v1", "#!/bin/sh\necho real-v1\n"))
		var hits atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			hits.Add(1)
			_, _ = w.Write(newTar)
		}))
		defer srv.Close()

		relDir := filepath.Join(dir, "releases", "v1")
		if err := os.MkdirAll(filepath.Join(relDir, "bin"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(relDir, "MANIFEST.json"), []byte(`{"version":"v1","sha256":"`+testSHA+`"}`), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(relDir, "bin", "jq"), []byte("#!/bin/sh\necho stale\n"), 0o755); err != nil {
			t.Fatal(err)
		}

		spec := Spec{Version: "v1", URL: srv.URL + "/v1.tar.gz", SHA256: newSHA, Size: int64(len(newTar)), Dir: dir}
		st, err := Ensure(context.Background(), spec, Options{HTTP: srv.Client(), Probe: okProbe})
		if err != nil || !st.Downloaded || st.Adopted || hits.Load() != 1 {
			t.Fatalf("manifest with mismatched sha256 must not be adopted: st=%+v err=%v hits=%d", st, err, hits.Load())
		}
	})

	t.Run("unmarked release with matching manifest sha256 is adopted", func(t *testing.T) {
		dir := filepath.Join(t.TempDir(), "tc")
		var hits atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			hits.Add(1)
			w.WriteHeader(http.StatusInternalServerError)
		}))
		defer srv.Close()

		relDir := filepath.Join(dir, "releases", "v2")
		if err := os.MkdirAll(relDir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(relDir, "MANIFEST.json"), []byte(`{"version":"v2","sha256":"`+testSHA+`"}`), 0o644); err != nil {
			t.Fatal(err)
		}

		spec := Spec{Version: "v2", URL: srv.URL + "/unused.tar.gz", SHA256: testSHA, Dir: dir}
		st, err := Ensure(context.Background(), spec, Options{HTTP: srv.Client(), Probe: okProbe})
		if err != nil || !st.Ready || !st.Adopted || st.Downloaded || hits.Load() != 0 {
			t.Fatalf("manifest with matching sha256 should be adopted: st=%+v err=%v hits=%d", st, err, hits.Load())
		}
	})

	t.Run("conflicting verified marker blocks adoption even when manifest sha256 matches", func(t *testing.T) {
		dir := filepath.Join(t.TempDir(), "tc")
		newTar, newSHA := makeTarGz(t, makeEntries("v2", "#!/bin/sh\necho fresh-v2\n"))
		var hits atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			hits.Add(1)
			_, _ = w.Write(newTar)
		}))
		defer srv.Close()

		relDir := filepath.Join(dir, "releases", "v2")
		if err := os.MkdirAll(relDir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(relDir, "MANIFEST.json"), []byte(`{"version":"v2","sha256":"`+newSHA+`"}`), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(relDir, ".verified-"+testSHA), []byte(`{"version":"v2","sha256":"`+testSHA+`"}`), 0o644); err != nil {
			t.Fatal(err)
		}

		spec := Spec{Version: "v2", URL: srv.URL + "/v2.tar.gz", SHA256: newSHA, Size: int64(len(newTar)), Dir: dir}
		st, err := Ensure(context.Background(), spec, Options{HTTP: srv.Client(), Probe: okProbe})
		if err != nil || !st.Downloaded || st.Adopted || hits.Load() != 1 {
			t.Fatalf("conflicting verified marker must block adoption: st=%+v err=%v hits=%d", st, err, hits.Load())
		}
	})
}
