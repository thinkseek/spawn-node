package identity_test

import (
	"crypto/ed25519"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/thinkseek/spawn-node/identity"
	"github.com/thinkseek/spawn-node/proto"
)

func open(t *testing.T) (*identity.State, string) {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "state")
	s, err := identity.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s, dir
}

func TestKeyCreatedOnceWithMode0600(t *testing.T) {
	s, dir := open(t)
	k1, err := s.LoadOrCreateKey()
	if err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(filepath.Join(dir, identity.KeyFile))
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("node.key mode %v, %v", fi.Mode(), err)
	}
	dfi, _ := os.Stat(dir)
	if dfi.Mode().Perm() != 0o700 {
		t.Fatalf("state dir mode %v", dfi.Mode())
	}
	k2, err := s.LoadOrCreateKey()
	if err != nil || !k1.Equal(k2) {
		t.Fatalf("second load returned another key (%v)", err)
	}
	if got := identity.NodeID(k1); !proto.IsLowerHex(got, 64) || got != proto.KeyID(k1.Public().(ed25519.PublicKey)) {
		t.Fatalf("node id %s", got)
	}
	if err := os.Chmod(filepath.Join(dir, identity.KeyFile), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := s.LoadKey(); err == nil {
		t.Fatal("a world-readable key was used")
	}
}

func TestBootCounterPersistsAndOrders(t *testing.T) {
	s, dir := open(t)
	b1, n1, err := s.NextBoot()
	if err != nil {
		t.Fatal(err)
	}
	if n1 != 1 || b1[:16] != "0000000000000001" || !proto.IsLowerHex(b1, 32) {
		t.Fatalf("first boot %s (%d)", b1, n1)
	}
	s.Close()
	s2, err := identity.Open(dir) // a new process
	if err != nil {
		t.Fatal(err)
	}
	defer s2.Close()
	b2, n2, err := s2.NextBoot()
	if err != nil || n2 != 2 || b2[:16] != "0000000000000002" || b2 <= b1 {
		t.Fatalf("second boot %s (%d) %v", b2, n2, err)
	}
	if c, _ := identity.BootCounter(b2); c != 2 {
		t.Fatalf("BootCounter = %d", c)
	}
	if identity.BootID(1, [8]byte{0x87, 0x96, 0xa5, 0xb4, 0xc3, 0xd2, 0xe1, 0xf0}) != "00000000000000018796a5b4c3d2e1f0" {
		t.Fatal("boot_id format differs from the fixture")
	}
}

func TestStateDirLockIsExclusive(t *testing.T) {
	_, dir := open(t)
	if _, err := identity.Open(dir); !errors.Is(err, identity.ErrLocked) {
		t.Fatalf("second Open: %v, want ErrLocked", err)
	}
}

func TestPrimaryPinRoundTrip(t *testing.T) {
	s, _ := open(t)
	if s.HasPrimary() {
		t.Fatal("pinned before enroll")
	}
	pub, _, _ := ed25519.GenerateKey(nil)
	if err := s.PinPrimary(pub); err != nil {
		t.Fatal(err)
	}
	got, err := s.PrimaryPub()
	if err != nil || !got.Equal(pub) {
		t.Fatalf("PrimaryPub: %v", err)
	}
}
