//go:build !linux

package front

import (
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
)

var (
	tmpSockSeq     atomic.Uint64
	peerUIDMatchMu sync.RWMutex
	peerUIDMatch   = func(peerUID, wantUID uint32) bool {
		return peerUID == wantUID
	}
)

func matchPeerUID(peerUID, wantUID uint32) bool {
	peerUIDMatchMu.RLock()
	fn := peerUIDMatch
	peerUIDMatchMu.RUnlock()
	return fn(peerUID, wantUID)
}

func setPeerUIDMatch(fn func(peerUID, wantUID uint32) bool) func() {
	peerUIDMatchMu.Lock()
	prev := peerUIDMatch
	peerUIDMatch = fn
	peerUIDMatchMu.Unlock()
	return func() {
		peerUIDMatchMu.Lock()
		peerUIDMatch = prev
		peerUIDMatchMu.Unlock()
	}
}

// BindPrivateUnixSocket creates a mode-0600 UNIX stream listener at sockPath.
func BindPrivateUnixSocket(sockPath string) (net.Listener, func(), error) {
	if sockPath == "" {
		return nil, nil, fmt.Errorf("front: unix socket path is empty")
	}
	dir := filepath.Dir(sockPath)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, nil, err
	}
	tmpPath := filepath.Join(dir, fmt.Sprintf(".out.tmp.%d.%d", os.Getpid(), tmpSockSeq.Add(1)))
	_ = os.Remove(tmpPath)
	ln, err := net.Listen("unix", tmpPath)
	if err != nil {
		return nil, nil, err
	}
	if err := os.Chmod(tmpPath, 0o600); err != nil {
		_ = ln.Close()
		_ = os.Remove(tmpPath)
		return nil, nil, err
	}
	if err := os.Rename(tmpPath, sockPath); err != nil {
		_ = ln.Close()
		_ = os.Remove(tmpPath)
		return nil, nil, err
	}
	var once sync.Once
	cleanup := func() {
		once.Do(func() {
			_ = ln.Close()
			_ = os.Remove(sockPath)
		})
	}
	return ln, cleanup, nil
}
