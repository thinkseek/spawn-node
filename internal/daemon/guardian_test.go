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

func TestConfigRejectsGuardianDBEnv(t *testing.T) {
	p := filepath.Join(t.TempDir(), "node.json")
	writeConfig(t, p, `{"guardian":{"enabled":true,"engine":"claude","env":{"DATABASE_URL":"postgres://secret"}}}`)
	if _, err := LoadConfig(p); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("LoadConfig(guardian DB env) = %v, want ErrInvalidConfig", err)
	}
}

func TestDaemonGuardianHeartbeatAndHotReload(t *testing.T) {
	bin := filepath.Join(t.TempDir(), "fake-guardian")
	if err := os.WriteFile(bin, []byte("#!/bin/sh\nexit 0\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	fh := &daemonGuardianHerdr{restartHerdr: restartHerdr{panes: map[string]map[string]string{}}}
	cfgPath := filepath.Join(t.TempDir(), "node.json")
	writeConfig(t, cfgPath, fmt.Sprintf(
		`{"sandbox":"direct-unsafe","holds":{"pg":"16"},"guardian":{"enabled":true,"engine":"claude","command":%q,"model":"opus-4"}}`, bin))

	n := newNode(t)
	n.gw.OnBeat = func(_ proto.Envelope, hb proto.Heartbeat, _ []byte) fakegw.Reply {
		n.mu.Lock()
		n.beats = append(n.beats, hb)
		n.mu.Unlock()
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

	var liveBeat *proto.GuardianBeat
	for deadline := time.Now().Add(3 * time.Second); time.Now().Before(deadline) && liveBeat == nil; time.Sleep(25 * time.Millisecond) {
		n.mu.Lock()
		for _, hb := range n.beats {
			if hb.Guardian != nil && hb.Guardian.State == proto.GuardianStateLive {
				liveBeat = hb.Guardian
			}
		}
		n.mu.Unlock()
	}
	if liveBeat == nil || liveBeat.TerminalLocal != "dg1" || liveBeat.Model != "opus-4" {
		t.Fatalf("heartbeat never reported live guardian: %+v", liveBeat)
	}

	writeConfig(t, cfgPath, fmt.Sprintf(
		`{"sandbox":"direct-unsafe","holds":{"pg":"16"},"herdr_socket":%q,"guardian":{"enabled":true,"engine":"claude","command":%q,"model":"opus-5"}}`,
		cfg.HerdrSocket, bin))
	if res := d.Reload(context.Background(), cfgPath); res.Event != EventReloaded {
		t.Fatalf("Reload = %+v, want %s", res, EventReloaded)
	}
	fh.mu.Lock()
	killed, spawned := fh.killed, fh.spawned
	fh.mu.Unlock()
	if killed != 0 || spawned != 1 {
		t.Fatalf("hot reload must not kill/respawn healthy guardian: killed=%d spawned=%d", killed, spawned)
	}
	if got := d.Guardian.Beat(); got == nil || got.Model != "opus-5" || got.TerminalLocal != "dg1" {
		t.Fatalf("Guardian.Beat() after reload = %+v", got)
	}
}
