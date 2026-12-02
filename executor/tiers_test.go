package executor

import (
	"reflect"
	"testing"

	"github.com/thinkseek/spawn-node/sandbox"
)

// SPAWN_GATE_BUILD_JOBS = SPAWN_GATE_JOBS = max(1, cores/gate_sandbox),
// SPAWN_GATE_HOST_JOBS = cores (§4.6): N252 192 cores / 12 gates = 16,
// N199 64 / 6 = 10.
func TestSizedEnv(t *testing.T) {
	for _, c := range []struct {
		cores int
		slots int64
		jobs  string
		host  string
	}{
		{192, 12, "16", "192"},
		{64, 6, "10", "64"},
		{4, 12, "1", "4"},
		{8, 0, "8", "8"},
		{0, 3, "1", "1"},
	} {
		got := SizedEnv(c.cores, c.slots)
		want := map[string]string{"SPAWN_GATE_BUILD_JOBS": c.jobs, "SPAWN_GATE_JOBS": c.jobs, "SPAWN_GATE_HOST_JOBS": c.host}
		if !reflect.DeepEqual(got, want) {
			t.Errorf("SizedEnv(%d, %d) = %v, want %v", c.cores, c.slots, got, want)
		}
	}
}

// A gate that failed with its tmpfs 99 % full ran out of L0.
func TestOverflowed(t *testing.T) {
	one, zero, sig := 1, 0, 9
	for _, c := range []struct {
		o    sandbox.Outcome
		fill int
		want bool
	}{
		{sandbox.Outcome{Started: true, ExitCode: &one}, 99, true},
		{sandbox.Outcome{Started: true, Signal: &sig}, 100, true},
		{sandbox.Outcome{Started: true, ExitCode: &one}, 98, false},
		{sandbox.Outcome{Started: true, ExitCode: &zero}, 100, false},
		{sandbox.Outcome{Started: false}, 100, false},
	} {
		if got := Overflowed(c.o, c.fill); got != c.want {
			t.Errorf("Overflowed(%+v, %d) = %v", c.o, c.fill, got)
		}
	}
}
