//go:build linux

package front

import (
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"syscall"
)

var (
	tmpSockSeq     atomic.Uint64
	peerUIDMatchMu sync.RWMutex
	// peerUIDMatch compares accepted peer UID against effective UID. Tests override
	// this hook transiently via setPeerUIDMatch to exercise peer-UID rejection deterministically.
	peerUIDMatch = func(peerUID, wantUID uint32) bool {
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

// BindPrivateUnixSocket atomically publishes a mode-0600 UNIX stream listener
// at sockPath under a sibling exclusive flock, verifying Linux SO_PEERCRED
// same-UID ownership on every accepted connection.
func BindPrivateUnixSocket(sockPath string) (net.Listener, func(), error) {
	if sockPath == "" {
		return nil, nil, fmt.Errorf("front: unix socket path is empty")
	}
	dir := filepath.Dir(sockPath)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, nil, fmt.Errorf("front: mkdir %s: %w", dir, err)
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		return nil, nil, fmt.Errorf("front: chmod %s: %w", dir, err)
	}

	lockPath := sockPath + ".lock"
	lockFile, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, nil, fmt.Errorf("front: open lock %s: %w", lockPath, err)
	}
	if err := syscall.Flock(int(lockFile.Fd()), syscall.LOCK_EX); err != nil {
		_ = lockFile.Close()
		return nil, nil, fmt.Errorf("front: flock %s: %w", lockPath, err)
	}

	tmpPath := filepath.Join(dir, fmt.Sprintf(".%d.%d.s", os.Getpid(), tmpSockSeq.Add(1)))
	_ = os.Remove(tmpPath)
	rawLn, err := net.Listen("unix", tmpPath)
	if err != nil {
		_ = syscall.Flock(int(lockFile.Fd()), syscall.LOCK_UN)
		_ = lockFile.Close()
		return nil, nil, fmt.Errorf("front: listen %s: %w", tmpPath, err)
	}
	if err := os.Chmod(tmpPath, 0o600); err != nil {
		_ = rawLn.Close()
		_ = os.Remove(tmpPath)
		_ = syscall.Flock(int(lockFile.Fd()), syscall.LOCK_UN)
		_ = lockFile.Close()
		return nil, nil, fmt.Errorf("front: chmod %s: %w", tmpPath, err)
	}
	if err := os.Rename(tmpPath, sockPath); err != nil {
		_ = rawLn.Close()
		_ = os.Remove(tmpPath)
		_ = syscall.Flock(int(lockFile.Fd()), syscall.LOCK_UN)
		_ = lockFile.Close()
		return nil, nil, fmt.Errorf("front: rename %s -> %s: %w", tmpPath, sockPath, err)
	}

	// Keep lock held across listener lifetime so concurrent starts cannot clobber sockPath.
	ln := &peerCredListener{
		Listener: rawLn,
		wantUID:  uint32(os.Geteuid()),
	}
	var once sync.Once
	cleanup := func() {
		once.Do(func() {
			_ = ln.Close()
			_ = os.Remove(sockPath)
			_ = syscall.Flock(int(lockFile.Fd()), syscall.LOCK_UN)
			_ = lockFile.Close()
		})
	}
	return ln, cleanup, nil
}

type peerCredListener struct {
	net.Listener
	wantUID uint32
}

func (l *peerCredListener) Accept() (net.Conn, error) {
	for {
		conn, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		uc, ok := conn.(*net.UnixConn)
		if !ok {
			_ = conn.Close()
			continue
		}
		if err := verifyPeerCred(uc, l.wantUID); err != nil {
			_ = uc.Close()
			continue
		}
		return uc, nil
	}
}

func verifyPeerCred(conn *net.UnixConn, wantUID uint32) error {
	sc, err := conn.SyscallConn()
	if err != nil {
		return err
	}
	var ucred *syscall.Ucred
	var optErr error
	if cerr := sc.Control(func(fd uintptr) {
		ucred, optErr = syscall.GetsockoptUcred(int(fd), syscall.SOL_SOCKET, syscall.SO_PEERCRED)
	}); cerr != nil {
		return cerr
	}
	if optErr != nil {
		return optErr
	}
	if ucred == nil || !matchPeerUID(ucred.Uid, wantUID) {
		return fmt.Errorf("front: unauthorized unix peer uid")
	}
	return nil
}
