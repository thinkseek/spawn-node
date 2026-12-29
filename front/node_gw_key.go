package front

import (
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/thinkseek/spawn-node/e2e"
)

const (
	// NodeKeyCacheTTL matches Rust `KEY_TTL` (120 seconds).
	NodeKeyCacheTTL = 120 * time.Second
	// NodeKeyCacheCap matches Rust `MAX_KEYS` (4096 entries).
	NodeKeyCacheCap = 4096
)

// CachedNodeKey holds a verified node Ed25519 public key and latest boot ID.
type CachedNodeKey struct {
	Pub    ed25519.PublicKey
	BootID string
}

type nodeKeyCacheEntry struct {
	cached CachedNodeKey
	at     time.Time
}

// NodeKeyCache caches node public keys fetched via `/ipc/v1/node/key` or enroll
// with a bounded capacity and TTL so hot beat/artifact traffic avoids redundant IPC calls.
type NodeKeyCache struct {
	mu      sync.Mutex
	entries map[string]nodeKeyCacheEntry
	ttl     time.Duration
	cap     int
	now     func() time.Time
}

// NewNodeKeyCache creates a bounded TTL key cache.
func NewNodeKeyCache(ttl time.Duration, capSize int, now func() time.Time) *NodeKeyCache {
	if capSize <= 0 {
		capSize = 1
	}
	if now == nil {
		now = time.Now
	}
	return &NodeKeyCache{
		entries: make(map[string]nodeKeyCacheEntry),
		ttl:     ttl,
		cap:     capSize,
		now:     now,
	}
}

// Get returns a non-expired cached key for nodeID, dropping expired entries lazily.
func (c *NodeKeyCache) Get(nodeID string) (CachedNodeKey, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	ent, ok := c.entries[nodeID]
	if !ok {
		return CachedNodeKey{}, false
	}
	if c.now().Sub(ent.at) >= c.ttl {
		delete(c.entries, nodeID)
		return CachedNodeKey{}, false
	}
	return ent.cached, true
}

// Put records a verified node key, evicting expired or oldest entries when at capacity.
func (c *NodeKeyCache) Put(nodeID string, pub ed25519.PublicKey, bootID string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if bootID == "" {
		// An empty boot_id from core must never erase a known boot id;
		// artifact routes fail closed on empty when no cached value exists.
		if prev, ok := c.entries[nodeID]; ok && prev.cached.BootID != "" {
			bootID = prev.cached.BootID
		}
	}
	now := c.now()
	if _, exists := c.entries[nodeID]; !exists && len(c.entries) >= c.cap {
		for k, v := range c.entries {
			if now.Sub(v.at) >= c.ttl {
				delete(c.entries, k)
			}
		}
		if len(c.entries) >= c.cap {
			var oldestKey string
			var oldestAt time.Time
			first := true
			for k, v := range c.entries {
				if first || v.at.Before(oldestAt) {
					oldestKey = k
					oldestAt = v.at
					first = false
				}
			}
			if !first {
				delete(c.entries, oldestKey)
			}
		}
	}
	pubCopy := append(ed25519.PublicKey(nil), pub...)
	c.entries[nodeID] = nodeKeyCacheEntry{
		cached: CachedNodeKey{Pub: pubCopy, BootID: bootID},
		at:     now,
	}
}

// Evict removes nodeID from the key cache.
func (c *NodeKeyCache) Evict(nodeID string) {
	c.mu.Lock()
	delete(c.entries, nodeID)
	c.mu.Unlock()
}

// LoadOrCreatePrimaryKey loads an Ed25519 PKCS#8 private key (v1, v2_ring, or
// v2_rfc8410) from path, refusing relative or unclean paths, symlink
// ancestors, a symlinked key file, or loose permissions (`mode & 0o077 != 0`).
// When path does not exist, a fresh mode-0600 PKCS#8 v1 key is generated and synced.
func LoadOrCreatePrimaryKey(path string) (ed25519.PrivateKey, error) {
	if err := validatePrimaryKeyPath(path); err != nil {
		return nil, err
	}
	_, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		if err := createPrimaryKeyFile(path); err != nil {
			return nil, err
		}
		return loadPrimaryKeyFile(path)
	}
	if err != nil {
		return nil, fmt.Errorf("node-gw: stat %s: %w", path, err)
	}
	return loadPrimaryKeyFile(path)
}

// validatePrimaryKeyPath rejects an empty, relative, unclean or root path,
// and any existing ancestor that is a symlink (or not a directory), so the
// key is always a private regular file at a literal absolute path.
func validatePrimaryKeyPath(path string) error {
	if path == "" {
		return errors.New("node-gw: primary key path is empty")
	}
	if !filepath.IsAbs(path) || filepath.Clean(path) != path || path == "/" {
		return fmt.Errorf("node-gw: primary key path %q must be a clean absolute path below /", path)
	}
	dir := filepath.Dir(path)
	sep := string(filepath.Separator)
	cur := sep
	for _, part := range strings.Split(strings.TrimPrefix(dir, sep), sep) {
		if part == "" {
			continue
		}
		cur = filepath.Join(cur, part)
		fi, err := os.Lstat(cur)
		if errors.Is(err, os.ErrNotExist) {
			break
		}
		if err != nil {
			return fmt.Errorf("node-gw: stat primary key parent %s: %w", cur, err)
		}
		if fi.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("node-gw: primary key path %s has symlink ancestor %s", path, cur)
		}
		if !fi.IsDir() {
			return fmt.Errorf("node-gw: primary key path %s has non-directory ancestor %s", path, cur)
		}
	}
	return nil
}

func createPrimaryKeyFile(path string) error {
	parent := filepath.Dir(path)
	if parent != "" && parent != "." {
		if err := os.MkdirAll(parent, 0o700); err != nil {
			return fmt.Errorf("node-gw: mkdir %s: %w", parent, err)
		}
	}
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return fmt.Errorf("node-gw: generate ed25519 key: %w", err)
	}
	der, err := e2e.MarshalEd25519PKCS8V1(priv)
	if err != nil {
		return err
	}
	defer zeroBytes(der)

	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return fmt.Errorf("node-gw: create %s: %w", path, err)
	}
	_, werr := f.Write(der)
	serr := f.Sync()
	cerr := f.Close()
	if err := errors.Join(werr, serr, cerr); err != nil {
		_ = os.Remove(path)
		return fmt.Errorf("node-gw: write %s: %w", path, err)
	}
	if parent != "" && parent != "." {
		if dir, derr := os.Open(parent); derr == nil {
			_ = dir.Sync()
			_ = dir.Close()
		}
	}
	return nil
}

func loadPrimaryKeyFile(path string) (ed25519.PrivateKey, error) {
	fi, err := os.Lstat(path)
	if err != nil {
		return nil, fmt.Errorf("node-gw: lstat %s: %w", path, err)
	}
	if fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("node-gw: %s is not a regular file", path)
	}
	if perm := fi.Mode().Perm(); perm&0o077 != 0 {
		return nil, fmt.Errorf("node-gw: %s has mode %04o; primary key must be 0600", path, perm)
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("node-gw: open %s: %w", path, err)
	}
	defer f.Close()
	der, err := io.ReadAll(io.LimitReader(f, 4097))
	if err != nil {
		return nil, fmt.Errorf("node-gw: read %s: %w", path, err)
	}
	defer zeroBytes(der)
	if len(der) > 4096 {
		return nil, fmt.Errorf("node-gw: %s exceeds 4096 bytes", path)
	}
	priv, err := e2e.ParseEd25519PKCS8(der)
	if err != nil {
		return nil, fmt.Errorf("node-gw: parse %s: %w", path, err)
	}
	return priv, nil
}

func zeroBytes(b []byte) {
	for i := range b {
		b[i] = 0
	}
}
