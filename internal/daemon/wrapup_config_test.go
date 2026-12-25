package daemon

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/thinkseek/spawn-node/agentexec"
)

func TestWrapUpGraceConfigResolutionAndValidation(t *testing.T) {
	c, err := LoadConfig("")
	if err != nil {
		t.Fatal(err)
	}
	if got := c.WrapUpGrace(); got != time.Duration(agentexec.DefaultWrapUpGraceS)*time.Second {
		t.Fatalf("default grace = %v, want %ds", got, agentexec.DefaultWrapUpGraceS)
	}

	dir := t.TempDir()
	load := func(body string) (*Config, error) {
		p := filepath.Join(dir, "node.json")
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		return LoadConfig(p)
	}

	for _, tc := range []struct {
		body string
		want time.Duration
	}{
		{`{"agent_wrap_up_grace_s":0}`, 0},
		{`{"agent_wrap_up_grace_s":30}`, 30 * time.Second},
		{`{"agent_wrap_up_grace_s":600}`, 600 * time.Second},
	} {
		c, err := load(tc.body)
		if err != nil {
			t.Fatalf("%s: %v", tc.body, err)
		}
		if got := c.WrapUpGrace(); got != tc.want {
			t.Fatalf("%s: grace = %v, want %v", tc.body, got, tc.want)
		}
	}

	for _, body := range []string{
		`{"agent_wrap_up_grace_s":-1}`,
		`{"agent_wrap_up_grace_s":601}`,
		`{"agent_wrap_up_grace_s":"120"}`,
	} {
		if _, err := load(body); err == nil {
			t.Fatalf("%s: expected validation error", body)
		} else if !strings.Contains(err.Error(), "agent_wrap_up_grace_s") {
			t.Fatalf("%s: error does not name the key: %v", body, err)
		}
	}
}

// The key is SIGHUP-reloadable and reaches the running executor; an invalid
// value refuses the reload and keeps the previous generation.
func TestReloadAppliesWrapUpGrace(t *testing.T) {
	_, d, path := reloadNode(t, `{"sandbox":"direct-unsafe","holds":{"pg":"16"}}`)
	if d.AgentExecutor == nil {
		t.Fatal("agent executor not constructed")
	}
	if got := d.AgentExecutor.WrapUpGrace(); got != 120*time.Second {
		t.Fatalf("boot grace = %v, want 120s default", got)
	}

	writeConfig(t, path, `{"sandbox":"direct-unsafe","holds":{"pg":"16"},"agent_wrap_up_grace_s":30}`)
	res := d.Reload(context.Background(), path)
	if res.Event != EventReloaded || !slices.Contains(res.Keys, "agent_wrap_up_grace_s") {
		t.Fatalf("reload = %+v, want reloaded with the new key", res)
	}
	if got := d.AgentExecutor.WrapUpGrace(); got != 30*time.Second {
		t.Fatalf("grace after reload = %v, want 30s", got)
	}

	writeConfig(t, path, `{"sandbox":"direct-unsafe","holds":{"pg":"16"},"agent_wrap_up_grace_s":0}`)
	res = d.Reload(context.Background(), path)
	if res.Event != EventReloaded {
		t.Fatalf("disable reload = %+v", res)
	}
	if got := d.AgentExecutor.WrapUpGrace(); got != 0 {
		t.Fatalf("grace after disable = %v, want 0", got)
	}

	writeConfig(t, path, `{"sandbox":"direct-unsafe","holds":{"pg":"16"},"agent_wrap_up_grace_s":700}`)
	res = d.Reload(context.Background(), path)
	if res.Event != EventReloadFailed || res.Reason != "invalid agent_wrap_up_grace_s" {
		t.Fatalf("invalid reload = %+v", res)
	}
	if got := d.AgentExecutor.WrapUpGrace(); got != 0 {
		t.Fatalf("grace kept after failed reload = %v, want 0", got)
	}
}
