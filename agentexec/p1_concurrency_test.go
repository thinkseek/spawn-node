package agentexec

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/thinkseek/spawn-node/proto"
)

type blockingSnap struct{ started chan context.Context }

func (m *blockingSnap) MaterializeSnapshot(ctx context.Context, _ proto.JobEpoch, _, _ string) error {
	select {
	case m.started <- ctx:
	default:
	}
	<-ctx.Done()
	return ctx.Err()
}

func snapExec(t *testing.T, mat SnapshotMaterializer) *Executor {
	zero := 0
	ex, err := New(Config{
		WorkRoot: t.TempDir(), Capacities: map[string]int64{"agent_claude": 1},
		EngineHomes: map[string]string{"claude": t.TempDir()}, Herdr: &scriptHerdr{exitCode: &zero},
		Self: "/bin/true", SnapshotMaterializer: mat,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ex.Close() })
	return ex
}

func TestStartSnapshotAsyncBoundedAndCancelable(t *testing.T) {
	mat := &blockingSnap{started: make(chan context.Context, 1)}
	resDir := filepath.Join(t.TempDir(), "res")
	raw, _ := json.Marshal(proto.AgentGrantInputs{Engine: "claude", SnapshotDigest: "sha256:" + strings.Repeat("a", 64)})
	g := &proto.Grant{V: 1, JobID: "agent-snap-block", LeaseEpoch: 1, Kind: proto.JobKindAgent, Cost: map[string]int64{"agent_claude": 1}, Inputs: raw}
	start := time.Now()
	job, err := snapExec(t, mat).Start(g, resDir)
	if err != nil {
		t.Fatal(err)
	}
	if time.Since(start) > 500*time.Millisecond {
		t.Fatalf("Start blocked %v", time.Since(start))
	}
	var matCtx context.Context
	select {
	case matCtx = <-mat.started:
	case <-time.After(3 * time.Second):
		t.Fatal("materializer did not start")
	}
	deadline, ok := matCtx.Deadline()
	if !ok || time.Until(deadline) <= 0 || time.Until(deadline) > snapshotMaterializeTimeout+2*time.Second {
		t.Fatal("materializer context not job-derived bounded deadline")
	}
	job.(*Job).Cancel("test-cancel")
	select {
	case <-matCtx.Done():
	case <-time.After(2 * time.Second):
		t.Fatal("materializer context not canceled")
	}
	select {
	case <-job.Done():
	case <-time.After(3 * time.Second):
		t.Fatal("job did not finish")
	}
}

func TestKeepLeaseRPCHonorsCallerContext(t *testing.T) {
	sockDir, err := os.MkdirTemp("/tmp", "kp-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(sockDir) })
	sock := filepath.Join(sockDir, "ka.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	started := make(chan struct{}, 1)
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case started <- struct{}{}:
		default:
		}
		<-r.Context().Done()
	})}
	go srv.Serve(ln)
	t.Cleanup(func() { _ = srv.Close() })
	ex, err := New(Config{KeepAgentSocket: sock, KeepRoutes: map[string]string{"claude": "claude-main"}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ex.Close() })
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		_, _, err := ex.acquireKeepForJobCtx(ctx, &proto.Grant{JobID: "j"}, proto.AgentGrantInputs{Engine: "claude"}, "claude-main", t.TempDir())
		done <- err
	}()
	select {
	case <-started:
	case <-time.After(3 * time.Second):
		t.Fatal("keep RPC did not start")
	}
	start := time.Now()
	cancel()
	select {
	case err := <-done:
		if err == nil || time.Since(start) > 2*time.Second {
			t.Fatalf("canceled keep RPC err=%v in %v", err, time.Since(start))
		}
	case <-time.After(3 * time.Second):
		t.Fatal("keep RPC did not return")
	}
}
