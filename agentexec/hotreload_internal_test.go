package agentexec

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/thinkseek/spawn-node/proto"
)

type fakeBoundaryPusher struct {
	calls []boundaryCall
	err   error
}

type boundaryCall struct {
	job     string
	epoch   uint64
	workDir string
}

func (f *fakeBoundaryPusher) PushCheckpoint(_ context.Context, job string, epoch uint64, workDir string) (string, error) {
	f.calls = append(f.calls, boundaryCall{job, epoch, workDir})
	if f.err != nil {
		return "", f.err
	}
	return "sha256:" + strings.Repeat("c", 64), nil
}

func testCheckpointJob(t *testing.T, p CheckpointPusher, dir string) *Job {
	t.Helper()
	e := &Executor{cfg: Config{CheckpointPusher: p, Logf: func(string, ...any) {}}}
	return &Job{
		e:  e,
		g:  &proto.Grant{JobID: "agent-cp001", LeaseEpoch: 5},
		r2: &r2{dir: dir},
	}
}

// TestPushBoundaryCheckpoint verifies the job-boundary hook captures the
// quiesced runtime-2 workspace (<job dir>/ws), records the digest and is
// best-effort (missing workspace / pusher error never panics).
func TestPushBoundaryCheckpoint(t *testing.T) {
	dir := t.TempDir()
	ws := filepath.Join(dir, "ws")
	if err := os.MkdirAll(ws, 0o700); err != nil {
		t.Fatal(err)
	}
	p := &fakeBoundaryPusher{}
	j := testCheckpointJob(t, p, dir)
	j.pushBoundaryCheckpoint()
	if len(p.calls) != 1 {
		t.Fatalf("pusher calls = %d, want 1", len(p.calls))
	}
	if p.calls[0].workDir != ws || p.calls[0].job != "agent-cp001" || p.calls[0].epoch != 5 {
		t.Fatalf("boundary call = %+v", p.calls[0])
	}
	j.mu.Lock()
	digest := j.lastSnapshotDigest
	j.mu.Unlock()
	if digest == "" || !proto.ValidSnapshotDigest(digest) {
		t.Fatalf("lastSnapshotDigest = %q", digest)
	}

	// No ws directory: no push attempt.
	empty := t.TempDir()
	p2 := &fakeBoundaryPusher{}
	j2 := testCheckpointJob(t, p2, empty)
	j2.pushBoundaryCheckpoint()
	if len(p2.calls) != 0 {
		t.Fatalf("expected no push without ws, got %+v", p2.calls)
	}

	// Nil pusher: no panic.
	j3 := testCheckpointJob(t, nil, dir)
	j3.pushBoundaryCheckpoint()

	// Pusher error: logged and swallowed (job outcome unchanged).
	pErr := &fakeBoundaryPusher{err: errors.New("cas down")}
	j4 := testCheckpointJob(t, pErr, dir)
	j4.pushBoundaryCheckpoint()
	if len(pErr.calls) != 1 {
		t.Fatalf("expected one attempt despite error, got %d", len(pErr.calls))
	}
	j4.mu.Lock()
	if j4.lastSnapshotDigest != "" {
		j4.mu.Unlock()
		t.Fatal("failed push must not record a digest")
	}
	j4.mu.Unlock()
}
