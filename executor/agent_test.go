package executor

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/thinkseek/spawn-node/artifacts"
	"github.com/thinkseek/spawn-node/cas"
	"github.com/thinkseek/spawn-node/mirror"
	"github.com/thinkseek/spawn-node/proto"
)

func TestHoldBasePreservesArtifactsError(t *testing.T) {
	t.Run("fetch_failed", func(t *testing.T) {
		h := newHarness(t)
		h.exec.cfg.Fetcher.Attempts = 1
		missing := cas.SHA256Of([]byte("missing-baseline")).String()
		u := proto.ArtifactURL{Role: "baseline_bundle", Digest: missing, Size: 64, URL: "/node/v1/artifacts/" + missing}
		_, _, err := h.exec.HoldBase(context.Background(), "agent-fetch-fail", "spawn-b7fb2686353ed291", h.repo.Base, []proto.ArtifactURL{u})
		var ae *artifacts.Error
		if !errors.As(err, &ae) || ae.Code != artifacts.CodeFetchFailed {
			t.Fatalf("got err=%v, want *artifacts.Error(%s)", err, artifacts.CodeFetchFailed)
		}
	})

	t.Run("digest_mismatch", func(t *testing.T) {
		h := newHarness(t)
		h.exec.cfg.Fetcher.Attempts = 1
		want := cas.SHA256Of([]byte("expected-baseline-bytes")).String()
		bad := []byte("corrupted-baseline-bytes")
		h.gw.PutArtifact(want, bad)
		u := proto.ArtifactURL{Role: "baseline_bundle", Digest: want, Size: int64(len(bad)), URL: "/node/v1/artifacts/" + want}
		_, _, err := h.exec.HoldBase(context.Background(), "agent-mismatch", "spawn-b7fb2686353ed291", h.repo.Base, []proto.ArtifactURL{u})
		var ae *artifacts.Error
		if !errors.As(err, &ae) || ae.Code != artifacts.CodeDigestMismatch {
			t.Fatalf("got err=%v, want *artifacts.Error(%s)", err, artifacts.CodeDigestMismatch)
		}
	})
}

func makeCommitBundle(t *testing.T, marker string) (string, []byte) {
	t.Helper()
	dir := t.TempDir()
	run := func(args ...string) string {
		t.Helper()
		cmd := exec.Command("git", args...)
		cmd.Dir = dir
		cmd.Env = []string{
			"PATH=" + os.Getenv("PATH"),
			"HOME=" + dir,
			"GIT_AUTHOR_NAME=spawn", "GIT_AUTHOR_EMAIL=spawn@localhost", "GIT_AUTHOR_DATE=1795600000 +0000",
			"GIT_COMMITTER_NAME=spawn", "GIT_COMMITTER_EMAIL=spawn@localhost", "GIT_COMMITTER_DATE=1795600000 +0000",
			"GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=/dev/null",
		}
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("git %v: %v: %s", args, err, out)
		}
		return string(out)
	}
	run("init", "-q", "-b", "main")
	run("config", "commit.gpgsign", "false")
	if err := os.WriteFile(filepath.Join(dir, "README"), []byte(marker+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	run("add", "README")
	run("commit", "-q", "-m", marker)
	shaOut := run("rev-parse", "HEAD")
	sha := shaOut[:len(shaOut)-1]
	run("branch", "spawn-base", sha)
	bundlePath := filepath.Join(t.TempDir(), "base.bundle")
	run("bundle", "create", bundlePath, "spawn-base")
	b, err := os.ReadFile(bundlePath)
	if err != nil {
		t.Fatal(err)
	}
	return sha, b
}

func TestHoldBaseNonDefaultRepoUpdatesWarmBases(t *testing.T) {
	h := newHarness(t)
	if wb := h.exec.WarmBases(); len(wb) != 0 {
		t.Fatalf("initial WarmBases = %v, want empty", wb)
	}

	_, rel1, err := h.exec.HoldBase(context.Background(), "agent-nd-1", "spawn-b7fb2686353ed291", h.repo.Base, []proto.ArtifactURL{h.baseline})
	if err != nil {
		t.Fatal(err)
	}
	defer rel1()

	if wb := h.exec.WarmBases(); !slices.Equal(wb, []string{h.repo.Base}) {
		t.Fatalf("after non-default HoldBase: WarmBases = %v, want [%s]", wb, h.repo.Base)
	}

	// Same commit in DefaultRepo is deduplicated across repos.
	_, relDup, err := h.exec.HoldBase(context.Background(), "agent-dup-1", DefaultRepo, h.repo.Base, []proto.ArtifactURL{h.baseline})
	if err != nil {
		t.Fatal(err)
	}
	defer relDup()
	if wb := h.exec.WarmBases(); !slices.Equal(wb, []string{h.repo.Base}) {
		t.Fatalf("after duplicate HoldBase: WarmBases = %v, want [%s]", wb, h.repo.Base)
	}

	// Populate more distinct commits across multiple repos to test cap (<= 4) and mtime order.
	c1, b1 := makeCommitBundle(t, "c1")
	c2, b2 := makeCommitBundle(t, "c2")
	c3, b3 := makeCommitBundle(t, "c3")
	c4, b4 := makeCommitBundle(t, "c4")
	u1 := h.publish("baseline_bundle", b1)
	u2 := h.publish("baseline_bundle", b2)
	u3 := h.publish("baseline_bundle", b3)
	u4 := h.publish("baseline_bundle", b4)

	hold := func(holder, repo, sha string, u proto.ArtifactURL) {
		t.Helper()
		_, rel, err := h.exec.HoldBase(context.Background(), holder, repo, sha, []proto.ArtifactURL{u})
		if err != nil {
			t.Fatalf("HoldBase(%s, %s): %v", repo, sha, err)
		}
		t.Cleanup(rel)
	}
	hold("agent-b-1", "spawn-repo-b", c1, u1)
	hold("agent-b-2", "spawn-repo-b", c2, u2)
	hold("agent-c-1", "spawn-repo-c", c3, u3)
	hold("agent-c-2", "spawn-repo-c", c4, u4)

	t0 := time.Unix(1_795_600_000, 0)
	setWarmTime := func(repo string, ts time.Time) {
		t.Helper()
		p := filepath.Join(h.exec.cfg.Root, "repos", repo+".git", "spawn-warm-bases")
		if err := os.Chtimes(p, ts, ts); err != nil {
			t.Fatal(err)
		}
	}
	setWarmTime("spawn", t0)
	setWarmTime("spawn-b7fb2686353ed291", t0.Add(5*time.Second))
	setWarmTime("spawn-repo-b", t0.Add(10*time.Second))
	setWarmTime("spawn-repo-c", t0.Add(20*time.Second))

	wb := h.exec.WarmBases()
	want := []string{c4, c3, c2, c1}
	if len(wb) != mirror.MaxWarm || !slices.Equal(wb, want) {
		t.Fatalf("WarmBases = %v, want %v", wb, want)
	}
	hb := proto.Heartbeat{
		V:          1,
		CellID:     "c0",
		SpecSHA256: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		State:      "idle",
		Edge:       proto.EdgeTimer,
		WarmBases:  wb,
	}
	if err := proto.ValidateHeartbeat(hb); err != nil {
		t.Fatalf("ValidateHeartbeat with WarmBases failed: %v", err)
	}
}
