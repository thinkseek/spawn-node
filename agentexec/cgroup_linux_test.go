//go:build linux

package agentexec

import (
	"net"
	"os"
	"path/filepath"
	"testing"
)

// The socket's server is this test process itself: same cgroup, shared.
func TestHerdrCgroupSelfServedSocketShared(t *testing.T) {
	self, ok := readCgroup2("self")
	if !ok {
		t.Skip("no cgroup v2 on this host")
	}
	dir, err := os.MkdirTemp("", "hc") // short: unix socket paths are bounded
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	sock := filepath.Join(dir, "core.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()
	if pid, err := socketPeerPID(sock); err != nil || pid != os.Getpid() {
		t.Fatalf("socketPeerPID = %d, %v; want %d", pid, err, os.Getpid())
	}
	r := HerdrCgroup(sock)
	if r.Placement != PlacementShared || r.Detail != self {
		t.Fatalf("HerdrCgroup = %+v, want shared in %q", r, self)
	}
}
