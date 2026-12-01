package result

import (
	"strings"
	"testing"
)

// Review round 11 (P2-7): ValidOutcome is upstream ResultMeta::validate's
// outcome rule: one of an exit code 0..255 and a signal 1..128, not both
// timed_out and self_fenced, some outcome, a valid agent_return.
func TestMetaValidOutcome(t *testing.T) {
	n := func(v int) *int { return &v }
	ret := &AgentReturn{Base: strings.Repeat("a", 40), Head: strings.Repeat("b", 40), BundleBytes: 3, BundleSHA256: strings.Repeat("c", 64)}
	for name, tc := range map[string]struct {
		m    Meta
		want bool
	}{
		"exit 0":               {Meta{ExitCode: n(0)}, true},
		"exit 255":             {Meta{ExitCode: n(255)}, true},
		"signal 1":             {Meta{Signal: n(1)}, true},
		"signal 128":           {Meta{Signal: n(128)}, true},
		"timed_out":            {Meta{TimedOut: true}, true},
		"self_fenced":          {Meta{SelfFenced: true}, true},
		"wrapper error":        {Meta{WrapperError: WrapSandboxFailed}, true},
		"exit with return":     {Meta{ExitCode: n(0), AgentReturn: ret}, true},
		"exit -1":              {Meta{ExitCode: n(-1)}, false},
		"exit 256":             {Meta{ExitCode: n(256)}, false},
		"signal 0":             {Meta{Signal: n(0)}, false},
		"signal 129":           {Meta{Signal: n(129)}, false},
		"exit and signal":      {Meta{ExitCode: n(0), Signal: n(9)}, false},
		"timed_out and fenced": {Meta{TimedOut: true, SelfFenced: true}, false},
		"no outcome":           {Meta{}, false},
		"invalid return":       {Meta{ExitCode: n(0), AgentReturn: &AgentReturn{Base: "x"}}, false},
	} {
		if got := tc.m.ValidOutcome(); got != tc.want {
			t.Errorf("%s: ValidOutcome %v, want %v", name, got, tc.want)
		}
	}
}
