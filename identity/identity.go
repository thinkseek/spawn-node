// Package identity is the node's persistent identity under
// $HOME/.spawn-node/state/: the Ed25519 key (node.key, 0600), the boot
// counter that orders this process against every earlier one, the pinned
// primary key (primary.pub), and the exclusive flock that keeps two daemons
// off one identity.
package identity

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"

	"github.com/thinkseek/spawn-node/proto"
)

// File names inside the state directory.
const (
	KeyFile         = "node.key"
	BootCounterFile = "boot_counter"
	PrimaryPubFile  = "primary.pub"
	LockFile        = "lock"
)

// ErrLocked means another process holds the state directory.
var ErrLocked = errors.New("state directory is locked by another spawn-node process")

// DefaultRoot is $HOME/.spawn-node. Everything persistent lives under $HOME,
// which the gate masks from candidate code (F6).
func DefaultRoot() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, ".spawn-node"), nil
}

// State is an open, exclusively locked state directory.
type State struct {
	Dir  string
	lock *os.File
	// rolledForward is set when Open finished a committed re-enrollment
	// (rolledBootID: the boot it was sent under, "" if no longer known);
	// ConsumeRolledForward reads and clears it.
	rolledForward bool
	rolledBootID  string
}

// Open creates dir (0700) if needed and takes an exclusive, non-blocking
// flock on dir/lock. The lock lives as long as the process or until Close.
func Open(dir string) (*State, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	if err := checkPrivate(dir, true); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(filepath.Join(dir, LockFile), os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		f.Close()
		if errors.Is(err, syscall.EWOULDBLOCK) {
			return nil, ErrLocked
		}
		return nil, fmt.Errorf("flock: %w", err)
	}
	s := &State{Dir: dir, lock: f}
	// A re-enrollment committed before a crash is finished before anything
	// reads the identity (see ReplaceDir).
	done, bootID, err := s.rollForward()
	if err != nil {
		s.Close()
		return nil, fmt.Errorf("finishing a committed re-enrollment: %w", err)
	}
	s.rolledForward, s.rolledBootID = done, bootID
	return s, nil
}

// ConsumeRolledForward reports whether Open finished a committed
// re-enrollment (a crash after its commit point), with the boot that
// re-enrollment was sent under ("" if no longer known), and clears it:
// only the first caller sees it.
func (s *State) ConsumeRolledForward() (ok bool, bootID string) {
	ok, bootID = s.rolledForward, s.rolledBootID
	s.rolledForward, s.rolledBootID = false, ""
	return ok, bootID
}

// Close releases the lock.
func (s *State) Close() error {
	if s.lock == nil {
		return nil
	}
	err := s.lock.Close()
	s.lock = nil
	return err
}

func (s *State) path(name string) string { return filepath.Join(s.Dir, name) }

// HasKey reports whether node.key exists.
func (s *State) HasKey() bool {
	_, err := os.Stat(s.path(KeyFile))
	return err == nil
}

// LoadOrCreateKey returns the node key, making it (PKCS#8 PEM, 0600,
// written atomically and fsynced) when there is none. A key file readable
// by group or others is refused rather than used.
func (s *State) LoadOrCreateKey() (ed25519.PrivateKey, error) {
	if s.HasKey() {
		return s.LoadKey()
	}
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	if err := s.WriteKey(priv); err != nil {
		return nil, err
	}
	return priv, nil
}

// WriteKey replaces node.key with priv (PKCS#8 PEM, 0600, written
// atomically and fsynced), whatever was there.
func (s *State) WriteKey(priv ed25519.PrivateKey) error {
	return writeKeyFile(s.path(KeyFile), priv)
}

func writeKeyFile(path string, priv ed25519.PrivateKey) error {
	if len(priv) != ed25519.PrivateKeySize {
		return errors.New("node key: want an Ed25519 private key")
	}
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return err
	}
	data := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
	return WriteFileDurable(path, data, 0o600)
}

// LoadKey reads node.key.
func (s *State) LoadKey() (ed25519.PrivateKey, error) {
	return loadKeyFile(s.path(KeyFile))
}

func loadKeyFile(p string) (ed25519.PrivateKey, error) {
	if err := checkPrivate(p, false); err != nil {
		return nil, err
	}
	data, err := os.ReadFile(p)
	if err != nil {
		return nil, err
	}
	block, _ := pem.Decode(data)
	if block == nil || block.Type != "PRIVATE KEY" {
		return nil, errors.New("node.key: not a PKCS#8 PEM private key")
	}
	k, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("node.key: %w", err)
	}
	priv, ok := k.(ed25519.PrivateKey)
	if !ok {
		return nil, errors.New("node.key: not an Ed25519 key")
	}
	return priv, nil
}

// NodeID is the hex SHA-256 of the raw public key.
func NodeID(priv ed25519.PrivateKey) string {
	return proto.KeyID(priv.Public().(ed25519.PublicKey))
}

// NextBoot increments the persistent boot counter (fsynced before it is
// used) and returns the new boot_id: 16 hex digits of the counter,
// big-endian, then 16 random hex digits.
func (s *State) NextBoot() (string, uint64, error) {
	var n uint64
	b, err := os.ReadFile(s.path(BootCounterFile))
	switch {
	case err == nil:
		n, err = strconv.ParseUint(strings.TrimSpace(string(b)), 10, 64)
		if err != nil {
			return "", 0, fmt.Errorf("boot_counter: %w", err)
		}
	case errors.Is(err, os.ErrNotExist):
	default:
		return "", 0, err
	}
	if n == ^uint64(0) {
		return "", 0, errors.New("boot_counter exhausted")
	}
	n++
	if err := WriteFileDurable(s.path(BootCounterFile), []byte(strconv.FormatUint(n, 10)+"\n"), 0o600); err != nil {
		return "", 0, err
	}
	var r [8]byte
	if _, err := rand.Read(r[:]); err != nil {
		return "", 0, err
	}
	return BootID(n, r), n, nil
}

// BootID formats a counter and 8 random bytes.
func BootID(counter uint64, random [8]byte) string {
	return fmt.Sprintf("%016x%s", counter, hex.EncodeToString(random[:]))
}

// BootCounter is the counter part of a boot_id.
func BootCounter(bootID string) (uint64, error) {
	if !proto.IsLowerHex(bootID, 32) {
		return 0, errors.New("boot_id: want 32 lowercase hex")
	}
	return strconv.ParseUint(bootID[:16], 16, 64)
}

// HasPrimary reports whether a primary key has been pinned.
func (s *State) HasPrimary() bool {
	_, err := os.Stat(s.path(PrimaryPubFile))
	return err == nil
}

// PinPrimary writes primary.pub (one line: base64url of the raw key).
func (s *State) PinPrimary(pub ed25519.PublicKey) error {
	if len(pub) != ed25519.PublicKeySize {
		return errors.New("primary key: want 32 bytes")
	}
	return WriteFileDurable(s.path(PrimaryPubFile), []byte(proto.B64U(pub)+"\n"), 0o600)
}

// PrimaryPub reads the pinned primary key.
func (s *State) PrimaryPub() (ed25519.PublicKey, error) {
	return readPrimaryPub(s.path(PrimaryPubFile))
}

func readPrimaryPub(p string) (ed25519.PublicKey, error) {
	b, err := os.ReadFile(p)
	if err != nil {
		return nil, err
	}
	raw, err := proto.DecodeB64U(strings.TrimSuffix(string(b), "\n"))
	if err != nil || len(raw) != ed25519.PublicKeySize {
		return nil, errors.New("primary.pub: not a base64url 32-byte key")
	}
	return ed25519.PublicKey(raw), nil
}

// WriteFileDurable writes a file atomically and durably: a temporary file
// in the same directory, fsync, rename, fsync of the directory.
func WriteFileDurable(path string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, "."+filepath.Base(path)+".tmp*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if err := tmp.Chmod(perm); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp.Name(), path); err != nil {
		return err
	}
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

// checkPrivate checks path itself (never what a symlink points at): a
// directory (dir) or a regular file, private to the owner.
func checkPrivate(path string, dir bool) error {
	fi, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("%s: is a symlink", path)
	}
	if dir != fi.IsDir() || (!dir && !fi.Mode().IsRegular()) {
		return fmt.Errorf("%s: unexpected file type", path)
	}
	if fi.Mode().Perm()&0o077 != 0 {
		return fmt.Errorf("%s: mode %04o is readable by others; want 0700/0600", path, fi.Mode().Perm())
	}
	return nil
}
