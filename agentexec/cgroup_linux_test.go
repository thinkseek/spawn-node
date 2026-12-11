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
	self, ok := readUnitCgroup("self")
	if !ok {
		t.Skip("no cgroup on this host")
	}
	// Pin the socket directory under short /tmp instead of TMPDIR: the
	// ADR-012 contract runs with a >=90-byte TMPDIR, and t.TempDir()/
	// MkdirTemp("") paths would push core.sock past the 108-byte sun_path
	// limit, so net.Listen would fail with "bind: invalid argument".
	dir, err := os.MkdirTemp("/tmp", "sn-hc")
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
