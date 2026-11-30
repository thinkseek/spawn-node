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
	for _, key := range []string{`"load1_milli"`, `"mem_available_mb"`} {
		if bytes.Contains(plainRaw, []byte(key)) {
			t.Fatalf("beat with nil telemetry fields unexpectedly contains %s: %s", key, plainRaw)
		}
	}

	for _, tc := range []struct {
		name  string
		load1 int64
		memMB int64
	}{
		{"zero values", 0, 0},
		{"typical node values", 1850, 32768},
		{"max wire size", proto.MaxWireSize, proto.MaxWireSize},
	} {
		t.Run(tc.name, func(t *testing.T) {
			hb := buildBeat(t)
			l, m := tc.load1, tc.memMB
			hb.Load1Milli = &l
			hb.MemAvailableMB = &m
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
			if got.MemAvailableMB == nil || *got.MemAvailableMB != tc.memMB {
				t.Fatalf("MemAvailableMB = %v, want %d", got.MemAvailableMB, tc.memMB)
			}
		})
	}

	for _, tc := range []struct {
		name   string
		mutate func(*proto.Heartbeat)
	}{
		{"negative load1_milli", func(h *proto.Heartbeat) { v := int64(-1); h.Load1Milli = &v }},
		{"load1_milli over MaxWireSize", func(h *proto.Heartbeat) { v := int64(proto.MaxWireSize) + 1; h.Load1Milli = &v }},
		{"negative mem_available_mb", func(h *proto.Heartbeat) { v := int64(-1); h.MemAvailableMB = &v }},
		{"mem_available_mb over MaxWireSize", func(h *proto.Heartbeat) { v := int64(proto.MaxWireSize) + 1; h.MemAvailableMB = &v }},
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
