package daemon

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/thinkseek/spawn-node/agentexec"
	"github.com/thinkseek/spawn-node/internal/fakegw"
	"github.com/thinkseek/spawn-node/proto"
)

type daemonGuardianHerdr struct {
	restartHerdr
	killed, spawned int
}

func (h *daemonGuardianHerdr) KillTerminal(_ context.Context, addr string) error {
	h.mu.Lock()
	h.killed++
	h.mu.Unlock()
	return h.restartHerdr.KillTerminal(context.Background(), addr)
}

func (h *daemonGuardianHerdr) RunTerminal(_ context.Context, req agentexec.RunTerminalReq) (string, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.spawned++
	addr := fmt.Sprintf("dg%d", h.spawned)
	h.panes[addr] = req.Labels
	return addr, nil
}

func TestDaemonGuardianConfigHeartbeatAndHotReload(t *testing.T) {
	tmp := t.TempDir()
	badPath, cfgPath, bin := filepath.Join(tmp, "bad.json"), filepath.Join(tmp, "node.json"), filepath.Join(tmp, "fake-guardian")
	writeConfig(t, badPath, `{"guardian":{"enabled":true,"engine":"claude","env":{"DATABASE_URL":"postgres://secret"}}}`)
	if _, err := LoadConfig(badPath); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("LoadConfig(guardian DB env) = %v, want ErrInvalidConfig", err)
	}
	if err := os.WriteFile(bin, []byte("#!/bin/sh\nexit 0\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	fh, n, liveCh := &daemonGuardianHerdr{restartHerdr: restartHerdr{panes: map[string]map[string]string{}}}, newNode(t), make(chan *proto.GuardianBeat, 1)
	writeConfig(t, cfgPath, fmt.Sprintf(`{"sandbox":"direct-unsafe","holds":{"pg":"16"},"guardian":{"enabled":true,"engine":"claude","command":%q,"model":"opus-4"}}`, bin))
	n.gw.OnBeat = func(_ proto.Envelope, hb proto.Heartbeat, _ []byte) fakegw.Reply {
		if hb.Guardian != nil && hb.Guardian.State == proto.GuardianStateLive {
			select {
			case liveCh <- hb.Guardian:
			default:
			}
		}
		return n.gw.Ack(proto.Ack{NextBeatMs: 30, LeaseTTLS: 90})
	}
	cfg, err := LoadConfig(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	cfg.HerdrSocket = noHerdr(n.root)
	n.cfg = cfg
	d := n.startWith(func(o *Options) {
		o.ConfigPath, o.HerdrClient, o.GuardianPollInterval = cfgPath, fh, 25*time.Millisecond
	})
	select {
	case live := <-liveCh:
		if live.TerminalLocal != "dg1" || live.Model != "opus-4" {
			t.Fatalf("live guardian beat = %+v", live)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("heartbeat never reported live guardian")
	}
	writeConfig(t, cfgPath, fmt.Sprintf(`{"sandbox":"direct-unsafe","holds":{"pg":"16"},"herdr_socket":%q,"guardian":{"enabled":true,"engine":"claude","command":%q,"model":"opus-5"}}`, cfg.HerdrSocket, bin))
	if res := d.Reload(context.Background(), cfgPath); res.Event != EventReloaded {
		t.Fatalf("Reload = %+v, want %s", res, EventReloaded)
	}
	fh.mu.Lock()
	killed, spawned := fh.killed, fh.spawned
	fh.mu.Unlock()
	if got := d.Guardian.Beat(); killed != 0 || spawned != 1 || got == nil || got.Model != "opus-5" || got.TerminalLocal != "dg1" {
		t.Fatalf("after reload: killed=%d spawned=%d beat=%+v", killed, spawned, got)
	}
	writeConfig(t, cfgPath, fmt.Sprintf(`{"sandbox":"direct-unsafe","holds":{"pg":"16"},"herdr_socket":%q,"guardian":{"enabled":true,"engine":"claude","command":%q,"model":"opus-6","env":{"SPAWN_KEEP_AGENT_SOCKET":"/tmp/keep.sock"}}}`, cfg.HerdrSocket, bin))
	if res := d.Reload(context.Background(), cfgPath); res.Event != EventReloadFailed {
		t.Fatalf("Reload(zeroKeep Keep socket env) = %+v, want %s", res, EventReloadFailed)
	}
	if got := d.Guardian.Beat(); got == nil || got.Model != "opus-5" || got.TerminalLocal != "dg1" {
		t.Fatalf("rejected reload mutated guardian state: %+v", got)
	}
}
