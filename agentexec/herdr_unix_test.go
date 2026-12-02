//go:build unix

package agentexec

import (
	"bufio"
	"context"
	"encoding/json"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"
)

func startUDSHerdrMock(t *testing.T, sock string) net.Listener {
	t.Helper()
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatalf("net.Listen(%q): %v", sock, err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				sc := bufio.NewScanner(conn)
				for sc.Scan() {
					var req struct {
						ID     any    `json:"id"`
						Method string `json:"method"`
					}
					if err := json.Unmarshal(sc.Bytes(), &req); err != nil {
						return
					}
					var res any
					switch req.Method {
					case "hello":
						res = map[string]any{"generation": 1, "version": "0.1.22", "core": map[string]any{"id": "herdr-core", "name": "herdr-core"}}
					case "server.status":
						res = map[string]any{"session": "spawn", "version": "herdr-0.9.0"}
					case "terminal.list":
						res = []string{"a-agent01"}
					default:
						res = map[string]any{}
					}
					b, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": req.ID, "result": res})
					_, _ = conn.Write(append(b, '\n'))
				}
			}(c)
		}
	}()
	return ln
}

func TestDefaultKillProcessGroupIdentityAndSafetyGuards(t *testing.T) {
	// Invalid/protected PIDs must be refused before any OS signaling.
	for _, badPID := range []int{-5, 0, 1} {
		if err := defaultKillProcessGroup(badPID, "123", syscall.Signal(0)); err == nil {
			t.Fatalf("expected error for invalid pid %d", badPID)
		}
	}

	selfPID := os.Getpid()
	selfStart, ok := processStartID(selfPID)
	if !ok || selfStart == "" {
		t.Fatalf("processStartID(selfPID=%d) failed: ok=%v start=%q", selfPID, ok, selfStart)
	}
	if err := defaultKillProcessGroup(selfPID, selfStart, syscall.Signal(0)); err == nil || !strings.Contains(err.Error(), "self pid") {
		t.Fatalf("expected self pid refusal, got %v", err)
	}

	if selfPGID, err := syscall.Getpgid(0); err == nil && selfPGID > 1 && selfPGID != selfPID {
		if pgidOfGroupLeader, err := syscall.Getpgid(selfPGID); err == nil && pgidOfGroupLeader == selfPGID {
			if pgStart, ok := processStartID(selfPGID); ok && pgStart != "" {
				if err := defaultKillProcessGroup(selfPGID, pgStart, syscall.Signal(0)); err == nil || !strings.Contains(err.Error(), "own process group") {
					t.Fatalf("expected own process group refusal for selfPGID=%d, got %v", selfPGID, err)
				}
			}
		}
	}

	// Non-leader child (sharing our PGID, no Setpgid) must be refused.
	nonLeader := exec.Command("sleep", "30")
	if err := nonLeader.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if nonLeader.Process != nil {
			_ = nonLeader.Process.Kill()
			_, _ = nonLeader.Process.Wait()
		}
	})
	nlStart, ok := processStartID(nonLeader.Process.Pid)
	if !ok || nlStart == "" {
		t.Fatalf("processStartID(nonLeader=%d) failed", nonLeader.Process.Pid)
	}
	if err := defaultKillProcessGroup(nonLeader.Process.Pid, nlStart, syscall.Signal(0)); err == nil || !strings.Contains(err.Error(), "not process group leader") {
		t.Fatalf("expected non-leader refusal for pid %d, got %v", nonLeader.Process.Pid, err)
	}

	// Parent PID must also be refused (either non-leader or own process group).
	if ppid := os.Getppid(); ppid > 1 {
		pStart, _ := processStartID(ppid)
		if err := defaultKillProcessGroup(ppid, pStart, syscall.Signal(0)); err == nil {
			t.Fatalf("expected parent pid %d refusal", ppid)
		}
	}

	// Real Setpgid=true child: empty or mismatched startID must fail; exact startID succeeds.
	leader := exec.Command("sleep", "30")
	leader.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := leader.Start(); err != nil {
		t.Fatal(err)
	}
	leaderPID := leader.Process.Pid
	t.Cleanup(func() {
		_ = syscall.Kill(-leaderPID, syscall.SIGKILL)
		_ = leader.Wait()
	})

	leaderStart, ok := processStartID(leaderPID)
	if !ok || leaderStart == "" {
		t.Fatalf("processStartID(leader=%d) failed", leaderPID)
	}
	if err := defaultKillProcessGroup(leaderPID, "", syscall.Signal(0)); err == nil {
		t.Fatalf("expected empty startID refusal for leader pid %d", leaderPID)
	}
	if err := defaultKillProcessGroup(leaderPID, "wrong-start-id", syscall.Signal(0)); err == nil || !strings.Contains(err.Error(), "start-time mismatch") {
		t.Fatalf("expected start-time mismatch refusal, got %v", err)
	}
	if err := defaultKillProcessGroup(leaderPID, leaderStart, syscall.Signal(0)); err != nil {
		t.Fatalf("expected Signal(0) to succeed with matching startID %q: %v", leaderStart, err)
	}
	if err := defaultKillProcessGroup(leaderPID, leaderStart, syscall.SIGKILL); err != nil {
		t.Fatalf("expected SIGKILL to succeed on pgid %d: %v", leaderPID, err)
	}
	if err := leader.Wait(); err == nil {
		t.Fatalf("expected SIGKILL-terminated child to exit non-zero")
	}
}

func TestVerifySocketOwnerAndModeRealUmask022(t *testing.T) {
	// Keep path short under /tmp (< 104-byte sun_path limit on Linux and Darwin).
	tmpShort, err := os.MkdirTemp("/tmp", "sp-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(tmpShort) })

	xdgDir := filepath.Join(tmpShort, "xdg")
	hDir := filepath.Join(xdgDir, "herdr-core")
	if err := os.MkdirAll(hDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(hDir, 0o700); err != nil {
		t.Fatal(err)
	}
	sock := filepath.Join(hDir, "spawn.sock")

	// Simulate real upstream herdr-core bind under umask 022 without chmod.
	oldMask := syscall.Umask(0o022)
	startUDSHerdrMock(t, sock)
	syscall.Umask(oldMask)

	fi, err := os.Stat(sock)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm()&0o022 != 0 {
		t.Fatalf("unexpected group/world write bit under umask 022: %04o", fi.Mode().Perm())
	}

	if err := verifySocketOwnerAndMode(sock, false); err != nil {
		t.Fatalf("verifySocketOwnerAndMode(umask-022 sock %04o, false) failed: %v", fi.Mode().Perm(), err)
	}
	if err := verifySocketOwnerAndMode(sock, true); err != nil {
		t.Fatalf("verifySocketOwnerAndMode(umask-022 sock %04o, true) failed: %v", fi.Mode().Perm(), err)
	}

	env := []string{"XDG_RUNTIME_DIR=" + xdgDir}
	if got := DiscoverHerdrSockets(env); len(got) == 0 || got[0] != sock {
		t.Fatalf("DiscoverHerdrSockets(umask-022) = %v, want first=%q", got, sock)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	hp := ProbeHerdr(ctx, sock)
	if !hp.OK || hp.Generation != 1 || hp.Version != "0.1.22" {
		t.Fatalf("ProbeHerdr(umask-022) = %+v", hp)
	}
	st, err := NewHerdrClient(sock).ServerStatus(ctx)
	if err != nil || st.Version != "herdr-0.9.0" {
		t.Fatalf("ServerStatus(umask-022) = (%+v, %v)", st, err)
	}

	// Group-writable (0770) and world-writable (0757) sockets must be rejected.
	for _, badMode := range []os.FileMode{0o770, 0o757} {
		if err := os.Chmod(sock, badMode); err != nil {
			t.Fatal(err)
		}
		if err := verifySocketOwnerAndMode(sock, false); err == nil {
			t.Fatalf("expected verifySocketOwnerAndMode to reject mode %04o", badMode)
		}
		if got := DiscoverHerdrSockets(env); slices.Contains(got, sock) {
			t.Fatalf("expected DiscoverHerdrSockets to reject mode %04o, got %v", badMode, got)
		}
	}

	// Explicit 0755 mode remains accepted inside 0700 parent directory.
	if err := os.Chmod(sock, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := verifySocketOwnerAndMode(sock, true); err != nil {
		t.Fatalf("verifySocketOwnerAndMode(0755, true) failed: %v", err)
	}
}

func TestWithinDirFoldCaseInsensitiveMatch(t *testing.T) {
	if !withinDirFold("/Users/Test/Work/State", "/users/test/work/state") {
		t.Fatal("expected exact case-folded match")
	}
	if !withinDirFold("/Users/Test/Work/State", "/USERS/TEST/WORK/STATE/sub/dir") {
		t.Fatal("expected nested case-folded subdir match")
	}
	if withinDirFold("/Users/Test/Work/State", "/users/test/work/state2") {
		t.Fatal("unexpected prefix false-positive match")
	}
}
