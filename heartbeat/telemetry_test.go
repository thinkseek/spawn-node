package heartbeat

import (
	"bytes"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/thinkseek/spawn-node/proto"
)

func TestLoad1AndMemAvailableInBeat(t *testing.T) {
	plain := newHarness(t, opts{})
	if hb, body := beatOf(t, plain); hb.Load1Milli != nil || hb.CPUPctTenths != nil || hb.ScratchBudgetMB != nil ||
		bytes.Contains(body, []byte(`"load1_milli"`)) || bytes.Contains(body, []byte(`"cpu_pct_tenths"`)) || bytes.Contains(body, []byte(`"scratch_budget_mb"`)) {
		t.Fatalf("beat without Load1/CPU/Storage carries telemetry fields: %s", body)
	}

	h := newHarness(t, opts{cfg: func(c *Config) {
		c.Load1 = func() (int64, error) { return 2450, nil }
		c.CPUPctTenths = func() (int64, error) { return 235, nil }
		c.Tiers = func() (l0, l1 proto.FreeTotal) {
			return proto.FreeTotal{Free: 1 << 40, Total: 1 << 40}, proto.FreeTotal{Free: 4096, Total: 8192}
		}
		c.Storage = func() Storage {
			return Storage{
				Memory: &proto.Memory{
					MemTotalBytes:           64 << 30,
					MemAvailBytes:           (32 << 30) + (512 << 20), // 33280 MiB
					EphemeralRAMBudgetBytes: 0,
				},
			}
		}
	}})
	hb, body := beatOf(t, h)
	if hb.Load1Milli == nil || *hb.Load1Milli != 2450 {
		t.Fatalf("Load1Milli = %v, want 2450\n%s", hb.Load1Milli, body)
	}
	if hb.CPUPctTenths == nil || *hb.CPUPctTenths != 235 {
		t.Fatalf("CPUPctTenths = %v, want 235\n%s", hb.CPUPctTenths, body)
	}
	// mem_available_mb is dead (AR-5C §1.4): mem_avail_bytes carries it.
	if bytes.Contains(body, []byte(`"mem_available_mb"`)) || hb.Memory == nil || hb.Memory.MemAvailBytes != (32<<30)+(512<<20) {
		t.Fatalf("memory telemetry: %s", body)
	}
	if hb.ScratchBudgetMB == nil || *hb.ScratchBudgetMB != (proto.FreeTotal{Free: 4096, Total: 8192}) {
		t.Fatalf("ScratchBudgetMB = %v\n%s", hb.ScratchBudgetMB, body)
	}
	if !h.loop.BeatFits(h.loop.Spec(), h.loop.getPools(), nil) {
		t.Fatalf("BeatFits returned false for telemetry-enabled beat")
	}

	for _, tc := range []struct {
		name string
		fn   func() (int64, error)
	}{
		{"probe error", func() (int64, error) { return 0, errors.New("boom") }},
		{"negative value", func() (int64, error) { return -5, nil }},
		{"over MaxWireSize", func() (int64, error) { return proto.MaxWireSize + 1, nil }},
	} {
		t.Run("ignores "+tc.name, func(t *testing.T) {
			bad := newHarness(t, opts{cfg: func(c *Config) { c.Load1 = tc.fn }})
			got, raw := beatOf(t, bad)
			if got.Load1Milli != nil || bytes.Contains(raw, []byte(`"load1_milli"`)) {
				t.Fatalf("%s was not omitted: %s", tc.name, raw)
			}
		})
	}

	for _, tc := range []struct {
		name string
		fn   func() (int64, error)
	}{
		{"cpu probe error", func() (int64, error) { return 0, errors.New("boom") }},
		{"negative cpu", func() (int64, error) { return -1, nil }},
		{"cpu over MaxCPUPctTenths", func() (int64, error) { return proto.MaxCPUPctTenths + 1, nil }},
	} {
		t.Run("ignores "+tc.name, func(t *testing.T) {
			bad := newHarness(t, opts{cfg: func(c *Config) { c.CPUPctTenths = tc.fn }})
			got, raw := beatOf(t, bad)
			if got.CPUPctTenths != nil || bytes.Contains(raw, []byte(`"cpu_pct_tenths"`)) {
				t.Fatalf("%s was not omitted: %s", tc.name, raw)
			}
		})
	}
}

func TestBeatFitsAgreesWithBuildBeatWithTelemetry(t *testing.T) {
	h := newHarness(t, opts{cfg: func(c *Config) {
		c.Load1 = func() (int64, error) { return 9007199254740991, nil }
		c.CPUPctTenths = func() (int64, error) { return proto.MaxCPUPctTenths, nil }
		c.Storage = func() Storage {
			return Storage{
				Memory: &proto.Memory{
					MemTotalBytes:           2 << 40,
					MemAvailBytes:           1843 << 30,
					EphemeralRAMBudgetBytes: 1331 << 30,
				},
			}
		}
	}})
	spec := h.loop.Spec()
	sawFit, sawOver := false, false
	for _, n := range []int{0, 10, 40, 80, 120} {
		var pools proto.Pools
		for i := range n {
			pools = append(pools, proto.Pool{Name: fmt.Sprintf("pool_%04d_padding", i), Free: 1, Total: 1})
		}
		fits := h.loop.BeatFits(spec, pools, nil)
		h.loop.SetSpecPools(spec, pools)
		body, built, err := h.loop.BuildBeat(proto.EdgeCompleted)
		if err != nil || built != fits {
			t.Fatalf("%d pools: BeatFits=%v BuildBeat=%v err=%v", n, fits, built, err)
		}
		if built {
			if len(body) > proto.MaxHeartbeatBody {
				t.Fatalf("%d pools: beat %d bytes > %d", n, len(body), proto.MaxHeartbeatBody)
			}
			if _, err := proto.ParseHeartbeat(body); err != nil {
				t.Fatalf("%d pools: ParseHeartbeat: %v", n, err)
			}
			if !strings.Contains(string(body), `"load1_milli":9007199254740991`) {
				t.Fatalf("%d pools: missing load1_milli in %s", n, body)
			}
		}
		sawFit, sawOver = sawFit || fits, sawOver || !fits
	}
	if !sawFit || !sawOver {
		t.Fatalf("did not cross 4 KiB budget (fit=%v over=%v)", sawFit, sawOver)
	}
}
