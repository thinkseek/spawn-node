package daemon

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/thinkseek/spawn-node/spec"
)

// agent_engine_models is validated; a bad one names its key, never a value.
func TestAgentEngineModelsValidation(t *testing.T) {
	path := filepath.Join(t.TempDir(), "node.json")
	for _, tc := range []struct {
		name, body string
		ok         bool
	}{
		{"valid", `{"agy":["gemini-3-pro","model_api/seed"],"claude":["claude-sonnet-4-6"]}`, true},
		{"bad_engine", `{"BAD ENGINE":["m"]}`, false},
		{"bad_model", `{"agy":["a b"]}`, false},
		{"long_model", `{"agy":["` + strings.Repeat("m", 129) + `"]}`, false},
		{"no_models", `{"agy":[]}`, false},
		{"duplicate", `{"agy":["m","m"]}`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			writeConfig(t, path, `{"sandbox":"direct-unsafe","agent_engine_models":`+tc.body+`}`)
			_, err := LoadConfig(path)
			var fe *FieldError
			if tc.ok && err != nil || !tc.ok && (!errors.As(err, &fe) || fe.Key != "agent_engine_models") {
				t.Fatalf("err = %v, want ok=%v", err, tc.ok)
			}
		})
	}
	many := make([]string, spec.MaxEngineModels+1)
	for i := range many {
		many[i] = fmt.Sprint("m", i)
	}
	if spec.ValidateEngineModels(map[string][]string{"agy": many}) == nil {
		t.Fatal("65 models accepted")
	}
}

// A SIGHUP reload applies agent_engine_models and publishes them as the spec's
// engine_models before the next beat; the event names the key only.
func TestReloadAgentEngineModels(t *testing.T) {
	n, d, path := reloadNode(t, baseConfig)
	writeConfig(t, path, `{"sandbox":"direct-unsafe","holds":{"pg":"16"},"agent_engine_models":{"agy":["gemini-3-pro"],"claude":["claude-sonnet-4-6"]}}`)
	if res := d.Reload(context.Background(), path); res.Event != EventReloaded || !slices.Equal(res.Keys, []string{"agent_engine_models"}) {
		t.Fatalf("reload = %+v", res)
	}
	var got map[string][]string
	eventually(t, 5*time.Second, "spec with engine_models", func() bool {
		raw, ok := n.lastSpec()["engine_models"]
		return ok && json.Unmarshal(raw, &got) == nil
	})
	if !slices.Equal(got["agy"], []string{"gemini-3-pro"}) || !slices.Equal(got["claude"], []string{"claude-sonnet-4-6"}) {
		t.Fatalf("engine_models = %v", got)
	}
	for _, l := range n.configLines() {
		if strings.Contains(l, "gemini") {
			t.Fatalf("event leaks a model: %s", l)
		}
	}
}
