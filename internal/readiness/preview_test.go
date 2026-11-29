package readiness_test

import (
	"reflect"
	"testing"

	"github.com/thinkseek/spawn-node/internal/readiness"
	"github.com/thinkseek/spawn-node/proto"
)

// Preview answers what Check would under other floors, node data and
// missing programs, from the verdicts held now (hysteresis included), and
// changes nothing: no verdict moves, nothing is logged, no pressure is
// reported.
func TestPreviewIsCheckWithoutEffects(t *testing.T) {
	h := host() // "/" has 50 GiB available, each data disk 500 GiB
	p := newProbe(h, readiness.Floors{})
	dirs := []string{"/data/spawn", "/data2/agent-work"}
	if got := p.Check(); len(got) != 0 {
		t.Fatalf("setup: Check = %v, want ready", got)
	}
	p.takePressure()
	logs := p.logged("readiness:")
	quiet := func(when string) {
		t.Helper()
		if n := p.logged("readiness:"); n != logs {
			t.Fatalf("%s: Preview logged (%d lines, want %d)", when, n, logs)
		}
		if pr := p.takePressure(); len(pr) != 0 {
			t.Fatalf("%s: Preview reported pressure %v", when, pr)
		}
	}

	// A raised root floor: the candidate verdict is low, the live one is not.
	if got := p.Preview(readiness.Floors{Root: 60 * gib}, dirs, nil); !reflect.DeepEqual(got, reasons(proto.UnreadyDiskLowRoot)) {
		t.Fatalf("Preview(root 60 GiB) = %v, want [%s]", got, proto.UnreadyDiskLowRoot)
	}
	quiet("raised floor")
	if got := p.Check(); len(got) != 0 {
		t.Fatalf("Check after Preview = %v: Preview moved a verdict", got)
	}
	if n := p.logged("readiness:"); n != logs {
		t.Fatalf("Check after Preview logged a change (%d lines, want %d)", n, logs)
	}
	p.takePressure()

	// Missing programs and the candidate node data count; the live ones do not.
	if got := p.Preview(readiness.Floors{}, dirs, []string{"bwrap"}); !reflect.DeepEqual(got, reasons(proto.UnreadyExecutorMissing)) {
		t.Fatalf("Preview(missing) = %v, want [%s]", got, proto.UnreadyExecutorMissing)
	}
	quiet("missing programs")
	h.Size("/data2", 1000*gib, 10*gib, 10*gib)
	if got := p.Preview(readiness.Floors{}, []string{"/data/spawn"}, nil); len(got) != 0 {
		t.Fatalf("Preview(/data only) = %v, want ready", got)
	}
	if got := p.Preview(readiness.Floors{Work: 20 * gib}, dirs, nil); !reflect.DeepEqual(got, reasons(proto.UnreadyDiskLowWorkdir)) {
		t.Fatalf("Preview(both data disks) = %v, want [%s]", got, proto.UnreadyDiskLowWorkdir)
	}
	quiet("candidate node data")
	h.Size("/data2", 1000*gib, 500*gib, 500*gib)

	// Hysteresis: once "/" is low, a lower floor previews ready only when
	// the reading reaches its recovery level (floor + a quarter).
	p.SetFloors(readiness.Floors{Root: 60 * gib}, nil)
	if got := p.Check(); !reflect.DeepEqual(got, reasons(proto.UnreadyDiskLowRoot)) {
		t.Fatalf("setup: Check(root 60 GiB) = %v", got)
	}
	p.takePressure()
	logs = p.logged("readiness:")
	if got := p.Preview(readiness.Floors{Root: 45 * gib}, dirs, nil); !reflect.DeepEqual(got, reasons(proto.UnreadyDiskLowRoot)) {
		t.Fatalf("Preview(root 45 GiB) while low = %v, want held low (recovery %d GiB)", got, readiness.Recovery(45*gib)/gib)
	}
	if got := p.Preview(readiness.Floors{Root: 30 * gib}, dirs, nil); len(got) != 0 {
		t.Fatalf("Preview(root 30 GiB) while low = %v, want ready", got)
	}
	quiet("hysteresis")
	if got := p.Check(); !reflect.DeepEqual(got, reasons(proto.UnreadyDiskLowRoot)) {
		t.Fatalf("Check after Preview = %v: Preview cleared a verdict", got)
	}
	if n := p.logged("readiness:"); n != logs {
		t.Fatalf("Check after Preview logged a change (%d lines, want %d)", n, logs)
	}
}
