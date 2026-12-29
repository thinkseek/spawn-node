package agentexec

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

func t3E2EBinary(t *testing.T) string {
	for _, p := range []string{os.Getenv("T3_BIN"), "/home/tiger/.t3/runtime/versions/0.1.16/t3"} {
		if fi, err := os.Stat(p); p != "" && err == nil && !fi.IsDir() {
			return p
		}
	}
	if p, err := exec.LookPath("t3"); err == nil {
		return p
	}
	t.Skip("t3 binary unavailable")
	return ""
}
func t3E2EStart(t *testing.T, bin, base, home, work string, port int) *exec.Cmd {
	lo, _ := os.OpenFile(filepath.Join(base, "t3-out.log"), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	le, _ := os.OpenFile(filepath.Join(base, "t3-err.log"), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	cmd := exec.Command(bin, "serve", "--no-browser", "--base-dir", home, "--host", "127.0.0.1", "--port", strconv.Itoa(port), work)
	cmd.Env = append(os.Environ(), "T3CODE_HOME="+home, "HOME="+filepath.Join(base, "home-env"))
	cmd.Stdout, cmd.Stderr, cmd.SysProcAttr = lo, le, &syscall.SysProcAttr{Setpgid: true}
	errOK(t, cmd.Start())
	pid := cmd.Process.Pid
	t.Cleanup(func() {
		_ = syscall.Kill(-pid, syscall.SIGTERM)
		_ = cmd.Wait()
		for i := 0; i < 100 && syscall.Kill(-pid, 0) == nil; i++ {
			time.Sleep(20 * time.Millisecond)
		}
		if syscall.Kill(-pid, 0) == nil {
			_ = syscall.Kill(-pid, syscall.SIGKILL)
			time.Sleep(200 * time.Millisecond)
		}
		check(t, syscall.Kill(-pid, 0) != nil, "isolated t3 group %d still running", pid)
	})
	return cmd
}
func TestT3LiveE2E(t *testing.T) {
	if os.Getenv("SPAWN_E2E_T3") != "1" {
		t.Skip("set SPAWN_E2E_T3=1")
	}
	bin, base := t3E2EBinary(t), t.TempDir()
	home, work := filepath.Join(base, "t3home"), filepath.Join(base, "work")
	_ = os.MkdirAll(filepath.Join(base, "home-env"), 0o700)
	_ = os.MkdirAll(work, 0o700)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	errOK(t, err)
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	cmd := t3E2EStart(t, bin, base, home, work, port)
	waitRT := func(pid int) t3ServerRuntime {
		for i := 0; i < 400; i++ {
			if rt, ok := readT3ServerRuntime(home); ok && rt.PID == pid {
				return rt
			}
			time.Sleep(50 * time.Millisecond)
		}
		t.Fatalf("runtime pid %d not secure/ready", pid)
		return t3ServerRuntime{}
	}
	rt := waitRT(cmd.Process.Pid)
	check(t, rt.Port == port && rt.Origin == fmt.Sprintf("http://127.0.0.1:%d", port) && strings.Contains(rt.ServerVersion, "0.1.16"), "runtime %+v", rt)
	env := append(os.Environ(), "T3CODE_HOME="+home, "HOME="+filepath.Join(base, "home-env"))
	addOut, err := exec.Command(bin, "project", "add", "--base-dir", home, "--title", "E2E Probe", work).CombinedOutput()
	errOK(t, err)
	projID := regexp.MustCompile(`[0-9a-f-]{36}`).FindString(string(addOut))
	check(t, projID != "", "project id missing: %s", addOut)
	var mu sync.Mutex
	var token string
	var errs []string
	be := NewObserveBackendWithOptions(ObserveOptions{DisableHostScan: true, ResolveT3Binary: func(string) string { return bin }, RunT3Command: func(ctx context.Context, b string, args []string, stdin string) ([]byte, error) {
		run := exec.CommandContext(ctx, b, args...)
		run.Env, run.Stdin = env, strings.NewReader(stdin)
		out, err := run.Output()
		mu.Lock()
		if err == nil && len(args) >= 3 && args[0] == "auth" && args[2] == "issue" {
			token = strings.TrimSpace(string(out))
		}
		if err != nil {
			errs = append(errs, err.Error())
		}
		mu.Unlock()
		return out, err
	}})
	client := be.t3WSClientFor(home, bin)
	t.Cleanup(client.Close)
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()
	_, err = client.ListThreads(ctx)
	errOK(t, err)
	client.mu.Lock()
	_, projCached := client.shellProjects[projID]
	client.mu.Unlock()
	mu.Lock()
	tok := token
	mu.Unlock()
	check(t, projCached && tok != "", "shell project=%v token=%v", projCached, tok != "")
	raw, err := client.call(ctx, "orchestration.launchThread", map[string]any{"commandId": "cmd:e2e-launch-1", "creationSource": "web", "projectId": projID, "title": "E2E Thread", "modelSelection": map[string]any{"instanceId": "codex", "model": "gpt-5.4"}, "runtimeMode": "full-access", "interactionMode": "default", "workspaceStrategy": map[string]any{"type": "root"}})
	errOK(t, err)
	var launched struct {
		ThreadID string `json:"threadId"`
	}
	check(t, json.Unmarshal(raw, &launched) == nil && launched.ThreadID != "", "launch result %s", raw)
	_, err = client.call(ctx, "orchestration.dispatchCommand", map[string]any{"type": "message.dispatch", "commandId": "cmd:e2e-msg-1", "threadId": launched.ThreadID, "messageId": "msg:e2e-1", "text": "hello e2e", "attachments": []any{
		map[string]any{"type": "file", "id": "att-e2e-file1", "name": "note.txt", "mimeType": "text/plain", "sizeBytes": 5, "source": map[string]any{"_tag": "pasted-text"}},
		map[string]any{"type": "image", "id": "att-e2e-img1", "name": "shot.png", "mimeType": "image/png", "sizeBytes": 10},
	}, "createdBy": "user", "creationSource": "web", "dispatchMode": map[string]any{"type": "start_immediately"}})
	errOK(t, err)
	errOK(t, client.EnsureThreadSubscription(ctx, launched.ThreadID))
	waitFor(t, func() bool { return client.ThreadSubscriptionReady(launched.ThreadID) }, "subscribeThread not ready")
	hot, ok := client.HotThreadProjection(launched.ThreadID)
	check(t, ok && hot.Thread.ThreadID == launched.ThreadID, "hot projection mismatch ok=%v", ok)
	client.mu.Lock()
	genBefore := client.gen
	client.mu.Unlock()
	_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGTERM)
	_ = cmd.Wait()
	cmd2 := t3E2EStart(t, bin, base, home, work, port)
	waitRT(cmd2.Process.Pid)
	waitFor(t, func() bool {
		client.mu.Lock()
		defer client.mu.Unlock()
		return client.gen > genBefore && client.conn != nil && client.shellSeqKnown && len(client.shellProjects) > 0
	}, "supervisor reconnect/shell recovery failed")
	lo, _ := os.ReadFile(filepath.Join(base, "t3-out.log"))
	le, _ := os.ReadFile(filepath.Join(base, "t3-err.log"))
	mu.Lock()
	blob := string(lo) + string(le) + strings.Join(errs, "\n")
	mu.Unlock()
	check(t, tok == "" || !strings.Contains(blob, tok), "bearer token leaked")
}
