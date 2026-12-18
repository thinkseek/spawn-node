package proto_test

import (
	"bytes"
	"testing"

	"github.com/thinkseek/spawn-node/proto"
)

func TestHeartbeatTelemetryFieldsRoundTripAndValidation(t *testing.T) {
	plainRaw, err := buildBeat(t).Marshal()
	if err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{`"load1_milli"`, `"cpu_pct_tenths"`, `"scratch_budget_mb"`, `"mem_available_mb"`} {
		if bytes.Contains(plainRaw, []byte(key)) {
			t.Fatalf("beat with nil telemetry fields unexpectedly contains %s: %s", key, plainRaw)
		}
	}

	for _, tc := range []struct {
		name     string
		load1    int64
		cpuTenth int64
		memMB    int64
	}{
		{"zero values", 0, 0, 0},
		{"typical node values", 1850, 206, 32768},
		{"max wire size", proto.MaxWireSize, proto.MaxCPUPctTenths, proto.MaxTmpfsBudgetMB},
	} {
		t.Run(tc.name, func(t *testing.T) {
			hb := buildBeat(t)
			l, c, m := tc.load1, tc.cpuTenth, tc.memMB
			hb.Load1Milli = &l
			hb.CPUPctTenths = &c
			hb.ScratchBudgetMB = &proto.FreeTotal{Free: m, Total: m}
			raw, err := hb.Marshal()
			if err != nil {
				t.Fatal(err)
			}
			got, err := proto.ParseHeartbeat(raw)
			if err != nil {
				t.Fatalf("ParseHeartbeat: %v\n%s", err, raw)
			}
			if got.Load1Milli == nil || *got.Load1Milli != tc.load1 {
				t.Fatalf("Load1Milli = %v, want %d", got.Load1Milli, tc.load1)
			}
			if got.CPUPctTenths == nil || *got.CPUPctTenths != tc.cpuTenth {
				t.Fatalf("CPUPctTenths = %v, want %d", got.CPUPctTenths, tc.cpuTenth)
			}
			if got.ScratchBudgetMB == nil || got.ScratchBudgetMB.Free != tc.memMB || got.ScratchBudgetMB.Total != tc.memMB {
				t.Fatalf("ScratchBudgetMB = %v, want %d", got.ScratchBudgetMB, tc.memMB)
			}
		})
	}

	for _, tc := range []struct {
		name   string
		mutate func(*proto.Heartbeat)
	}{
		{"negative load1_milli", func(h *proto.Heartbeat) { v := int64(-1); h.Load1Milli = &v }},
		{"load1_milli over MaxWireSize", func(h *proto.Heartbeat) { v := int64(proto.MaxWireSize) + 1; h.Load1Milli = &v }},
		{"negative cpu_pct_tenths", func(h *proto.Heartbeat) { v := int64(-1); h.CPUPctTenths = &v }},
		{"cpu_pct_tenths over MaxCPUPctTenths", func(h *proto.Heartbeat) { v := proto.MaxCPUPctTenths + 1; h.CPUPctTenths = &v }},
		{"negative scratch_budget_mb free", func(h *proto.Heartbeat) { h.ScratchBudgetMB = &proto.FreeTotal{Free: -1, Total: 1} }},
		{"scratch_budget_mb free over total", func(h *proto.Heartbeat) { h.ScratchBudgetMB = &proto.FreeTotal{Free: 2, Total: 1} }},
		{"scratch_budget_mb total over its bound", func(h *proto.Heartbeat) {
			h.ScratchBudgetMB = &proto.FreeTotal{Total: proto.MaxTmpfsBudgetMB + 1}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			hb := buildBeat(t)
			tc.mutate(&hb)
			if err := proto.ValidateHeartbeat(hb); err == nil {
				t.Fatalf("ValidateHeartbeat accepted %s", tc.name)
			}
			raw, err := hb.Marshal()
			if err != nil {
				t.Fatal(err)
			}
			if _, err := proto.ParseHeartbeat(raw); err == nil {
				t.Fatalf("ParseHeartbeat accepted %s: %s", tc.name, raw)
			}
		})
	}
}
