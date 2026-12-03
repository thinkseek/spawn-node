package executor

import (
	"context"
	"errors"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/thinkseek/spawn-node/artifacts"
	"github.com/thinkseek/spawn-node/cas"
	"github.com/thinkseek/spawn-node/proto"
)

// Phase 2B: an agent's context pack is fetched digest-verified into the
// store and pinned for its holder until released; bytes that do not hash
// to the digest fail closed as digest_mismatch, nothing pinned.
func TestFetchArtifactContextPack(t *testing.T) {
	h := newHarness(t)
	pack := []byte("a context pack's bytes")
	a := h.publish(proto.ArtifactRoleContextPack, pack)
	const holder = "agent-0123456789.1.context"
	p, release, err := h.exec.FetchArtifact(context.Background(), holder, a)
	if err != nil {
		t.Fatal(err)
	}
	if b, err := os.ReadFile(p); err != nil || string(b) != string(pack) {
		t.Fatalf("stored %q %v", b, err)
	}
	if !slices.Contains(h.exec.cfg.Store.PinNames(PinOwnerLease), holder) {
		t.Fatalf("not pinned: %v", h.exec.cfg.Store.PinNames(PinOwnerLease))
	}
	release()
	if slices.Contains(h.exec.cfg.Store.PinNames(PinOwnerLease), holder) {
		t.Fatal("still pinned after release")
	}

	// Served bytes that are not the digest's.
	bad := cas.SHA256Of([]byte("what the grant names")).String()
	h.gw.PutArtifact(bad, []byte("something else"))
	a2 := proto.ArtifactURL{Role: proto.ArtifactRoleContextPack, Digest: bad, Size: 14, URL: "/node/v1/artifacts/" + bad}
	_, _, err = h.exec.FetchArtifact(context.Background(), holder, a2)
	var ae *artifacts.Error
	if !errors.As(err, &ae) || ae.Code != artifacts.CodeDigestMismatch {
		t.Fatalf("mismatch: %v", err)
	}
	if slices.Contains(h.exec.cfg.Store.PinNames(PinOwnerLease), holder) || h.exec.cfg.Store.Has(cas.MustDigest(bad)) {
		t.Fatal("a mismatched pack stayed pinned or stored")
	}
}

// CR R1 P1-4: a context pack is fetched only with a declared size of
// 1..proto.MaxContextPackBytes, and the download stops one byte past it:
// a body longer than declared is refused, nothing stored, no partial file
// left, nothing pinned.
func TestFetchArtifactBounded(t *testing.T) {
	h := newHarness(t)
	const holder = "agent-0123456789.1.context"
	big := []byte(strings.Repeat("context ", 4096))
	a := h.publish(proto.ArtifactRoleContextPack, big)
	gets := h.gw.ArtifactGets(a.Digest)
	for _, size := range []int64{0, -1, proto.MaxContextPackBytes + 1} {
		u := a
		u.Size = size
		_, _, err := h.exec.FetchArtifact(context.Background(), holder, u)
		var ae *artifacts.Error
		if !errors.As(err, &ae) || ae.Code != artifacts.CodeFetchFailed {
			t.Errorf("size %d: %v", size, err)
		}
	}
	if h.gw.ArtifactGets(a.Digest) != gets {
		t.Fatal("an undeclared or oversized pack was requested")
	}
	short := a
	short.Size = 16 // the body is longer than the grant says
	_, _, err := h.exec.FetchArtifact(context.Background(), holder, short)
	var ae *artifacts.Error
	if !errors.As(err, &ae) || ae.Code != artifacts.CodeFetchFailed {
		t.Fatalf("oversized body: %v", err)
	}
	d := cas.MustDigest(a.Digest)
	if h.exec.cfg.Store.Has(d) || slices.Contains(h.exec.cfg.Store.PinNames(PinOwnerLease), holder) {
		t.Fatal("an oversized body was stored or stayed pinned")
	}
	if fi, err := os.Stat(h.exec.cfg.Store.PartialPath(d)); err == nil && fi.Size() > short.Size {
		t.Fatalf("partial file of %d bytes left past the declared %d", fi.Size(), short.Size)
	}
}
